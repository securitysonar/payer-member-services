# Backend (AWS)

The member services backend on AWS: DynamoDB for data, three Lambda functions
for the tools, and Amazon Bedrock AgentCore Gateway as the MCP gateway in front
of them. The Azure build of the same backend is in
[`docs/azure/design/backend.md`](../../azure/design/backend.md).

## Data

Four DynamoDB tables, on demand, all deleted with the stack
(`platforms/aws/infra/member_services_infra/data.py`):

| Table | Partition key | Sort key | Notes |
|---|---|---|---|
| Members | `memberId` | — | Links a member to a plan |
| Plans | `planId` | — | Deductible, out-of-pocket maximum, copays, coinsurance |
| Claims | `memberId` | `claimId` | Keyed by member, so every lookup is made under the caller |
| Appeals | `memberId` | `appealId` | Written by `submit_appeal` |

Seed data is synthetic (`core/neptune_core/seed/`, shared with every platform)
and loaded into Members, Plans and Claims by a CDK custom resource
(`BatchWriteItem`) on create and whenever the seed changes. The whole seed must
fit in one call (25 items); the build fails if it grows past that. Appeals
starts empty.

Each Lambda function has its own role with only the table access its tool
needs (`platforms/aws/infra/member_services_infra/backend.py`):

| Function | DynamoDB access |
|---|---|
| claims | read Claims |
| benefits | read Members and Plans |
| appeals | read Claims; `PutItem` on Appeals (no update or delete) |

## Tools

| Tool | Function | Table access |
|---|---|---|
| `list_claims`, `get_claim` | claims | read Claims |
| `get_benefits` | benefits | read Members, Plans |
| `submit_appeal` | appeals | read Claims, `PutItem` on Appeals |

The Gateway (`platforms/aws/infra/member_services_infra/gateway.py`), in order:

1. **Authenticates the member, not the agent.** Inbound auth is `CUSTOM_JWT` on
   the Cognito user pool, with the app client as the only allowed audience.
   The authorizer type can't be changed after the Gateway is created.
2. **Copies the token for the tools.** A REQUEST interceptor
   (`platforms/aws/backend/interceptor/interceptor.py`) copies the verified
   bearer token into `x-member-token`, overwriting any value the caller sent.
   It forwards ID tokens only (access tokens don't carry `custom:member_id`),
   makes no access decision, and never logs the token.
3. **Asks the policy engine.** The Cedar policy engine runs in `ENFORCE` mode.
   Two policies permit the four tools, and only for an `AgentCore::OAuthUser`
   whose token carries `custom:member_id`; anything else is denied by default.
   Policies are created with `FAIL_ON_ANY_FINDINGS` validation.
4. **Calls the tool.** Each target is a Lambda function called with the
   Gateway's own role (`GATEWAY_IAM_ROLE`), and allowlists only the
   `x-member-token` header. The Gateway's role can invoke the three functions
   and the interceptor and ask the policy engine; its trust policy is limited
   to this account and this Gateway.

Appeal reasons must be 1–1,000 characters; the appeals function checks this.

## The member check (M2): the backend verifies the token

M1 trusted an `x-member-id` header inside the Lambda client context. Lambda's
`Invoke` API lets any caller with `lambda:InvokeFunction` supply its own
client context, so a direct invoke could forge that header and read any
member's claims. An earlier proof (2026-12-02) tested direct invocation without
a forged context, so its "direct invoke returns 403" result doesn't cover
this case.

M2 removes the trusted header:

1. The Gateway verifies the member's Cognito ID token (`CUSTOM_JWT`, audience =
   the app client).
2. The REQUEST interceptor copies that token into `x-member-token`,
   overwriting any value the caller sent. Targets allowlist only that header.
3. Each function (`platforms/aws/backend/lambdas/gateway_identity.py`,
   `member_token.py`) refuses a call with no Gateway metadata (403,
   `not_gateway`), then verifies the token itself: RS256 only, signature
   against the pool's published keys, issuer, audience, expiry,
   `token_use = id`, and a non-empty `custom:member_id`. Failure is 401
   (`bad_token`). The member comes only from that claim, never from tool
   arguments, the client context or any other header.

`custom:member_id` is immutable and there is no self sign-up, so only an
administrator sets it, once (`platforms/aws/scripts/create_test_members.py`).
ID and access tokens are valid for 60 minutes, refresh tokens for 12 hours
(`identity.py`).

Lookups run under the caller's member ID as the partition key, so another
member's claim is "not found" (404), never "forbidden". Every call writes one
`ssc-07` audit line to CloudWatch Logs with the Gateway request ID, the Lambda
request ID, and the token's `sub` and `jti`, never the token itself.

## The independent record

The stack has its own CloudTrail trail
(`platforms/aws/infra/member_services_infra/audit.py`). It logs only this
Gateway's data events (no management events, so it doesn't double-bill an
account trail), with log file validation on, to an S3 bucket that blocks public
access and accepts writes only from CloudTrail for this trail. The agent's role
and the Lambda roles have no grant on the bucket.

Each `InvokeGateway` record carries the Gateway request ID, the verified
token's `sub` and `jti`, and the Lambda request ID in `downstreamRequestIds`.
The Lambda request ID is assigned by Lambda, not the caller, so it is the join
key: a backend audit line whose Lambda request ID has no `InvokeGateway` record
is a call that skipped the Gateway. The SSC-07 proof
(`platforms/aws/scripts/prove_ssc07.py`) reports these.

The bucket and its records are deleted with the stack (30-day expiry, auto
delete), so export `evidence/aws/ssc-07/` before destroying.

## What this leaves

- A direct invoke with a forged client context needs a valid, unexpired ID
  token signed by the pool. With one, it reaches only that token's member,
  which the Gateway path allows anyway. Tests cover forged headers, foreign
  keys, `alg: none`, HS256, wrong issuer or audience, access tokens and
  expired tokens.
- A stolen ID token works for its member until it expires (60 minutes), by
  either path. That is the same boundary the agent design accepts. The join
  shows such a call as a backend line with no `InvokeGateway` record.
- The Gateway request ID in the audit line comes from the client context and
  can be forged, including by replaying a real one. The Lambda request ID
  can't, which is why the join uses it.

Verified live on 2026-12-10 (31/31 checks):
[`evidence/aws/ssc-07/`](../../../evidence/aws/ssc-07/). That run also
confirmed that the Gateway passes a full ID token through the allowlisted
header to a Lambda target, and accepts tool schemas with no properties
(`list_claims`, `get_benefits`), both open questions in the M2 design.

Not yet covered (assessor, 2026-12-11,
[`evidence/aws/assessor/`](../../../evidence/aws/assessor/)):

- The agent runtime uses `PUBLIC` network mode, so its egress isn't restricted
  (SSC-02 fail). The Lambda functions are not in a VPC.
- The trail bucket has no Object Lock and is deleted with the stack, as set for
  a teardown-friendly lab. An account administrator could delete records;
  production needs Object Lock or a bucket in a separate log-archive account.
- The backend audit lines are in CloudWatch Logs, which the functions' own
  roles can write. They are not the independent record; CloudTrail is, and the
  join is what makes a forged or missing line visible. The assessor warns that
  the agent's execution role can write telemetry (SSC-14 warn).
- DynamoDB data-plane reads are not logged to CloudTrail, so a direct table
  read by a principal with a data grant is not in the independent record.
