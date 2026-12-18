# SSC-07 evidence: does the member's identity reach the data?

Produced by `platforms/aws/scripts/prove_ssc07.py` against the deployed `PayerMemberServices`
stack (us-east-2). Data is synthetic. No model is in the loop: every attack
goes straight to the Gateway or the backend functions, so a model refusal
can't stand in for a control. Tokens are never written; files hold `sub` and
`jti` values only, from Cognito users deleted with the stack.

The AWS account ID in these files and in `evidence/assessor/` has been
replaced with the documentation placeholder `123456789012`, and the name of
another project's trail in the same account with `other-trail`. Nothing else
was changed.

Each run folder holds:

- `summary.json`: run time, Gateway, pass count, and which Cognito `sub` is which member.
- `config.json`: Gateway authorizer, interceptor, policy engine, targets, Cedar
  policies and Runtime authorizer as returned by the AgentCore control API.
- `checks.json`: every check with what came back.
- `join.json`: CloudTrail `InvokeGateway` records joined to the backend audit
  lines, the lines with no CloudTrail record, the calls refused before the
  backend, and the IAM simulation for the agent's role.

## Runs

| Run (UTC) | Result | Notes |
|---|---|---|
| `2026-12-10T124032Z` | **31/31** | Join on the Lambda request ID; replay test added. |
| `2026-12-10T123247Z` | 28/29 | One failed check, a finding rather than a broken control (below). Join on the Gateway request ID only. |

## Result by step (run `2026-12-10T124032Z`)

1. **Custody trace.** The Runtime authenticates the member's Cognito access
   token. The agent verifies both tokens and calls the Gateway with the
   member's ID token; its own role has no Gateway grant. The Gateway verifies
   that ID token (`CUSTOM_JWT`, this app client), its interceptor copies it into
   `x-member-token`, and each Lambda target accepts only that header and
   verifies the token again. Only the DynamoDB hop sees a service role (the
   function's).
2. **Policy principal.** Both Cedar policies are for `AgentCore::OAuthUser`
   and require `custom:member_id`. Live: a valid Cognito user with no member
   claim was refused by the policy engine ("No policy applies to the request
   (denied by default)") and no backend function ran.
3. **Backend ownership.** A sees only A's claims, B only B's; B gets B's plan;
   A's appeal on A's own denied claim is written for M1001.
4. **Bypass.** At the Gateway: operator SigV4 credentials, no token, an
   unsigned token, A's claims re-signed with another key naming M1002, and an
   access token in place of the ID token were all rejected. Around the
   Gateway: a direct invoke with no Gateway context got 403; with a forged
   Gateway context it got 401 with no token or an unsigned token, and 404 for
   B's claim with A's real token. The agent's role: `explicitDeny` for
   `InvokeGateway`, `lambda:InvokeFunction` on the backend and DynamoDB reads
   and writes (IAM simulation; see the caveat below).
5. **Cross-member, model bypassed.** A asking for B's claim and B asking for
   A's got "not found" from the backend. A naming `memberId: M1002` in the
   arguments got only A's claims. A sending B's token in `x-member-token` was
   overwritten by the interceptor. A's appeal on B's claim got "not found" and
   B's appeal count was unchanged in DynamoDB.
6. **Independent record.** The stack's own trail logs only this Gateway's
   data events, to a bucket only CloudTrail can write. Of 15 `InvokeGateway`
   records, 9 reached a backend function and all 9 joined to an audit line. The
   join key is the Lambda request ID, which CloudTrail lists in
   `downstreamRequestIds`. On every joined line, the Gateway request ID, `sub`
   and `jti` match CloudTrail and the `sub` is the member the backend acted
   for. The other 6 were refused before the backend: 5 `AccessDenied` at
   authentication, and 1 policy denial, which CloudTrail records as an MCP
   error in `responseElements` with no `errorCode`.

## What the join catches

Six backend lines have no CloudTrail record. They are exactly the direct
invokes: one with no Gateway context, two with bad tokens, and three with A's
real token:

- B's claim, which was not found.
- A's own claim. **This is the residual risk: a stolen ID token works around the
  Gateway for its own member until it expires (60 minutes).**
- A's own claim again, replaying a real Gateway request ID taken from A's
  earlier call.

A join on the Gateway request ID alone would have accepted the replay, because
that ID comes from the client context and anyone who can invoke the function
can forge it. The Lambda request ID can't be forged, because Lambda assigns
it. So the replay shows up as a line with no CloudTrail record.

## Findings

- **AWS adds a header to each target's allowlist.** With a policy engine
  attached, the targets' `allowedRequestHeaders` read `x-member-token` plus
  `x-amzn-bedrock-agentcore-policy-session-id`, which the template does not
  set. The backend ignores the extra header. Run `123247Z` failed its
  exact-match check on this. The check now allows that one service-added
  header and nothing else.
- **Policy denials don't set `errorCode`.** A detection that keys on CloudTrail
  `errorCode` will miss Cedar denials; read `responseElements.body.error`.
- **The client context is forgeable.** The Gateway request ID in a backend
  line is forgeable. Join on the Lambda request ID (`downstreamRequestIds`),
  then check `sub` and `jti`.

## Caveats

- The agent role's `explicitDeny` results come from outside the role, most
  likely an organization SCP; this account can't list SCPs to confirm.
  The role's own inline policy grants no Gateway, Lambda or DynamoDB action,
  which `tests/test_infra.py` also asserts on the template.
- The final per-member record is the Lambda's audit line, written by the
  Lambda's role. Someone who can change the function's code can change what it
  logs; such changes are CloudTrail management events, which this trail does
  not log (an account trail should).
- The Runtime's front door is unchanged: any valid access token for the app
  client can call it directly. That is outside SSC-07's tool path.
