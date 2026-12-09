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

Every function takes the member only from the `x-member-id` header that the
Gateway's interceptor sets (M2), never from tool arguments. Another member's
claim is "not found". A call without Gateway metadata is refused (403), a
Gateway call without a member is refused (401), and every call writes one
audit line with the Gateway request ID for the CloudTrail join.

## Known weakness: the Gateway check can be forged

The functions decide that a call came from the Gateway by looking for Gateway
metadata in `context.client_context.custom`. Lambda's `Invoke` API lets any
caller with `lambda:InvokeFunction` supply its own client context, so a
principal that can invoke the function directly could send a forged
`bedrockAgentCoreToolName` and `x-member-id` and read any member's claims.

An earlier proof (2026-12-02) tested direct invocation without a forged client
context, so its "direct invoke returns 403" result doesn't cover this case.
This hasn't been tested against a live function here yet.

Options for M2, to decide before the SSC-07 proof:

1. **Backend verifies the member's token itself.** Allowlist the bearer token
   to the target and have each function verify it against the user pool JWKS,
   taking the member ID from verified claims. Strongest: the backend trusts no
   header. Needs a check that the Gateway can pass the token to a Lambda
   target.
2. **Signed member header.** The interceptor adds an HMAC over the member ID
   and request ID with a key only it and the backend hold; the backend
   verifies it.
3. **Limit who can invoke.** Grant `lambda:InvokeFunction` only to the
   Gateway role and deny it to everyone else with an SCP or permission
   boundary. Lambda resource policies can only allow, and same-account
   identity policies (for example an administrator's) still allow invoke, so
   this needs organization-level controls.

The proof's bypass step (step 4) should add a forged-client-context invoke.
