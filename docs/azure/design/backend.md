# Backend (Azure)

The same member services backend as AWS ([`docs/aws/design/backend.md`](../../aws/design/backend.md)),
built on Azure: Cosmos DB for NoSQL for data, three Azure Function Apps for the
tools, and Azure API Management (APIM) as the MCP gateway in front of them.

## Data

One Cosmos DB for NoSQL account (serverless), database `neptune-healthcare`,
four containers, all deleted with the resource group:

| Container | Partition key | Item `id` | Notes |
|---|---|---|---|
| Members | `/memberId` | `memberId` | Links a member to a plan |
| Plans | `/planId` | `planId` | Deductible, out-of-pocket maximum, copays, coinsurance |
| Claims | `/memberId` | `claimId` | Partitioned by member, so every lookup is made under the caller |
| Appeals | `/memberId` | `appealId` | Written by `submit_appeal` |

The account has `disableLocalAuth: true`: there are no account keys, and every
caller uses Entra ID and Cosmos DB SQL role assignments. Seed data is the same
synthetic set as AWS (`core/neptune_core/seed/`), loaded into Members, Plans and
Claims by `platforms/azure/scripts/seed_cosmos.py` under the deployer's Entra
identity (`data.bicep` can grant the deployer a data contributor role for this).
Appeals starts empty.

Each Function App has its own managed identity and only the data roles its tool
needs (`platforms/azure/infra/modules/data.bicep`):

| Function App | Cosmos DB access |
|---|---|
| claims | read and query on Claims |
| benefits | read and query on Members and Plans |
| appeals | read and query on Claims; read and create on Appeals (no replace, upsert or delete) |

## Tools

| Tool | Function App | Container access |
|---|---|---|
| `list_claims`, `get_claim` | claims | read Claims |
| `get_benefits` | benefits | read Members, Plans |
| `submit_appeal` | appeals | read Claims, `create_item` on Appeals |

APIM exposes the Function Apps' REST operations as MCP tools. The inbound policy
(`platforms/azure/infra/policies/mcp-inbound.xml`), in order:

1. Returns 503 when the `kill-switch` named value is `true` (SSC-15).
2. Validates the member's Entra access token (`validate-azure-ad-token`):
   tenant, audience (the tools app's `api://` URI or its client ID) and the
   `Tools.Invoke` scope. Failure is 401.
3. Returns 403 if the token has no member ID claim or no `oid`.
4. Allows only the MCP lifecycle methods and `tools/call` for the four tools,
   and requires an appeal reason of 1–1,000 characters.
5. Removes `memberId`, `member_id`, `userId` and `user_id` from tool arguments.
6. Deletes any `x-member-id` header, sets `x-member-token` to the verified
   token (overwriting any value the caller sent), and sets
   `x-gateway-request-id` to the APIM request ID.

A second policy (`rest-backend-auth.xml`) replaces `Authorization` with a token
for APIM's own managed identity, which is what the Function Apps' platform
authentication accepts.

## The member check: the backend verifies the token

Every Function App checks two things, independently:

1. **Platform authentication (EasyAuth)** requires an Entra token for the
   backend app (`api://az-payer-functions-backend`) and allows only APIM's
   managed identity as the caller. Anything else gets 401 before the code runs.
2. **The function code** (`backend/functions/shared/gateway_identity.py`,
   `member_token.py`) refuses a call with no `x-gateway-request-id` (403,
   `not_gateway`), then verifies the token in `x-member-token` itself: RS256
   only, signature against Entra's published keys, issuer, audience, expiry,
   the `Tools.Invoke` scope, and non-empty `sub` and `oid`. Failure is 401
   (`bad_token`).

The member comes only from the verified token's member ID claim, never from
tool arguments or any other header. Entra v2.0 tokens carry the directory
extension as an `extn.member_id` array; the code accepts exactly one non-empty
value and refuses an empty or multi-valued one. The member ID is set on the user
by an administrator (`platforms/azure/scripts/create_test_members.py`).

Lookups run under the caller's member ID as the partition key, so another
member's claim is "not found" (404), never "forbidden". Every call writes one
`ssc-07` audit line to Application Insights with the gateway request ID, the
platform-assigned Function `InvocationId`, and the token's `oid`, `sub` and
`uti`, never the token itself. Each response echoes `x-ms-invocation-id`, so
APIM's gateway log records the same `InvocationId`.

## What this leaves

- A direct call to a Function App needs both a token for APIM's managed
  identity and a valid member token Entra signed for that member. With both, it
  reaches only that token's member, which the gateway path allows anyway.
- A stolen member token works for its member until it expires, by either path.
  This deployment sets no token lifetime policy, so Entra's default lifetime
  applies.
- `x-gateway-request-id` is a header, so a caller holding APIM's identity could
  forge it. The `InvocationId` can't be forged: Azure Functions assigns it. APIM
  gateway logs stream to storage with an immutability (WORM) policy. A backend
  audit line whose `InvocationId` has no matching gateway log entry is a call
  that skipped the gateway; the SSC-07 proof
  (`platforms/azure/scripts/prove_ssc07.py`) reports these.

Verified live on 2026-12-17 and again on 2026-12-18 (24/24 checks each run):
[`evidence/azure/ssc-07/`](../../../evidence/azure/ssc-07/).

Not yet covered:

- The WORM policy on the gateway log container is unlocked, with one-day
  retention, so the lab can be torn down. An unlocked policy can be removed;
  production needs a locked one (assessor SSC-14 warn,
  [`evidence/azure/assessor/`](../../../evidence/azure/assessor/)).
- Cosmos DB, APIM and the Function Apps have public network access enabled
  (assessor SSC-02 fail). EasyAuth and the member token check still apply on
  the public endpoints.
- Cosmos DB data-plane requests are not yet written to the WORM audit store, so
  a direct database read with a valid data role is not in the immutable record.
