# Backend (M1)

## Data

Four DynamoDB tables, on demand, all deleted with the stack:

| Table | Key | Notes |
|---|---|---|
| Members | `memberId` | Links a member to a plan |
| Plans | `planId` | Deductible, out-of-pocket maximum, copays, coinsurance |
| Claims | `memberId`, `claimId` | Keyed by member, so every lookup is made under the caller |
| Appeals | `memberId`, `appealId` | Written by `submit_appeal` |

Seed data is synthetic (`backend/seed/`) and loaded by a CDK custom resource
(`BatchWriteItem`) on create and whenever the seed changes.

## Tools

| Tool | Function | Table access |
|---|---|---|
| `list_claims`, `get_claim` | `claims` | read Claims |
| `get_benefits` | `benefits` | read Members, Plans |
| `submit_appeal` | `appeals` | read Claims, `PutItem` on Appeals |

Every function takes the member only from the ID token in `x-member-token`,
which it verifies itself (`member_token.py`), never from tool arguments or any
other header. Another member's claim is "not found". A call without Gateway
metadata is refused (403), a call without a valid member ID token is refused
(401, `bad_token`), and every call writes one audit line with the Gateway
request ID and the token's `sub` and `jti` for the CloudTrail join.

## The member check (M2): the backend verifies the token

M1 trusted an `x-member-id` header inside the Lambda client context. Lambda's
`Invoke` API lets any caller with `lambda:InvokeFunction` supply its own
client context, so a direct invoke could forge that header and read any
member's claims. An earlier proof (2026-12-02) tested direct invocation without
a forged context, so its "direct invoke returns 403" result doesn't cover
this case.

M2 removes the trusted header:

1. The Gateway verifies the member's Cognito ID token (CUSTOM_JWT, audience =
   the app client).
2. The REQUEST interceptor copies that token into `x-member-token`,
   overwriting any value the caller sent. Targets allowlist only that header.
3. Each function verifies the token again: RS256 only, signature against the
   pool's JWKS, issuer, audience, expiry, `token_use = id`, and a non-empty
   `custom:member_id`. The member comes only from that claim.

`custom:member_id` is immutable and there is no self sign-up, so only an
administrator sets it, once.

What this leaves:

- A direct invoke with a forged client context now needs a valid, unexpired
  ID token signed by the pool. With one, it reaches only that token's member,
  which the Gateway path allows anyway. Tests cover forged headers, foreign
  keys, `alg: none`, HS256, wrong issuer or audience, access tokens and
  expired tokens.
- A stolen ID token works for its member until it expires (60 minutes), by
  either path. That is the same boundary the agent design accepts.
- The Gateway request ID in the audit line comes from the client context and
  can be forged. The token `jti` can't, and CloudTrail records it for each
  `InvokeGateway` call. An audit line whose `jti` has no CloudTrail
  `InvokeGateway` event is a call that skipped the Gateway; the SSC-07 proof
  (M4) reports these, and its bypass step adds a forged-client-context invoke.

Not yet verified live: that the Gateway passes a full ID token (about 1 KB)
through an allowlisted header to a Lambda target, and that it accepts tool
schemas with no properties (`list_claims`, `get_benefits`).
