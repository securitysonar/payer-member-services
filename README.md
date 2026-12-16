# Neptune Healthcare: payer member services agent

A reference AI agent for the member services desk of Neptune Healthcare, a
fictitious health plan, built by Security Sonar to test whether an end user's identity reaches the data an
agent reads on their behalf. It is the reference workload for the AgentCore
part of Security Sonar's agent platform research series, scored against the
Security Sonar Agent Platform Controls (SSC-01 to SSC-15) and the NIST AI RMF.

**Status:** M4: SSC-07 proven live on 2026-12-10, 31/31 (`evidence/ssc-07/`), with the stack's own CloudTrail trail for Gateway data events. Built so far: the agent on AgentCore Runtime (direct code deployment), Cognito, the AgentCore Gateway (JWT authorizer, interceptor, Cedar policy engine in ENFORCE) and a backend that verifies the member's ID token itself. M2 was verified live on 2026-12-08.

## What it will do (v1)

A signed-in member asks about their own claims and benefits and can file an
appeal on one of their own claims. v1 covers only the identity path from the
member to the data (control SSC-07):

- The agent runtime verifies the member's access token; the agent verifies
  the ID token itself and binds the two.
- The agent calls tools with the member's verified token, never with its own
  role.
- The tool gateway verifies the token again, sets the member ID from it, and
  enforces Cedar policies whose principal is the member.
- The backend acts only for the member the gateway names, answers "not
  found" for anyone else's records, refuses calls that bypass the gateway,
  and logs every read against the member it was for.

All member, plan and claims data is synthetic.

## Architecture

[![Architecture of the payer member services agent on AWS Bedrock AgentCore (v1): a member signs in with Amazon Cognito; the AgentCore Runtime and the agent verify the member's tokens; the AgentCore Gateway verifies the ID token again, its interceptor forwards it as x-member-token, and its Cedar policy engine enforces per-member policy; the claims, benefits and appeals Lambda tools each verify the token again before reading DynamoDB. A direct Lambda invoke with a forged Gateway context is refused. A CloudTrail trail on the Gateway and the backend audit lines are joined on the Lambda request ID.](docs/architecture/architecture.png)](docs/architecture/architecture.svg)

Where the member's identity is checked on the way to the data. Every hop verifies the member's token again; none trusts the one before it. Full-size SVG: [`docs/architecture/architecture.svg`](docs/architecture/architecture.svg).

## Layout

| Path | Contents |
|---|---|
| `agent/` | The agent (Strands on AgentCore Runtime): token checks, tool guard, Gateway client |
| `backend/lambdas/` | Claims, benefits and appeals tools; each verifies the member's token |
| `backend/interceptor/` | Gateway interceptor that forwards the member's ID token |
| `infra/` | AWS CDK app: one stack for identity, data, backend, gateway, agent and audit |
| `scripts/` | Deploy, destroy, live smoke tests (`smoke_m2.py`, `smoke_m3.py`), the SSC-07 proof (`prove_ssc07.py`) |
| `tests/` | Unit tests |
| `backend/seed/` | Synthetic members, plans and claims |
| `ui/` | Streamlit UI for trying the deployed agent |
| `docs/design/` | Design notes ([backend](docs/design/backend.md)) |
| `docs/architecture/` | Architecture diagram (SVG, and a PNG render) |

## Development

```bash
uv sync --all-extras
uv run pytest
uv run ruff check .
```

## Deploy and destroy

All infrastructure is a single AWS CDK (Python) stack, `PayerMemberServices`,
in `infra/`. Nothing is created by hand or by script outside CDK.

```bash
scripts/deploy.sh                       # synth --strict, diff, deploy
scripts/destroy.sh                      # cdk destroy, then check for leftovers
scripts/destroy.sh --delete-leftovers   # also delete service-created log groups
```

The data is synthetic, so the stack is built to be removed completely:

- An aspect sets a DESTROY deletion policy on every resource, overriding
  construct defaults that retain tables, log groups and keys. A unit test
  fails if any resource in the synthesized template would be retained.
- S3 buckets are created with `auto_delete_objects=True`.
- No termination protection.
- `destroy.sh` confirms the stack is gone, waits 45 seconds, then lists log
  groups that AWS services create at runtime outside CloudFormation, or that
  a Lambda invoked during delete recreated (seen on the first live destroy).

Two things `cdk destroy` does not remove: container images and files that
CDK publishes to the bootstrap bucket and repository (clean with `cdk gc`),
and the CDK bootstrap stack itself, which other CDK apps in the account may
share. Export any evidence (for example `evidence/ssc-07/`) before
destroying, because the CloudTrail bucket goes with the stack.

Lambda packages are built locally with `uv` for Linux arm64; without `uv`,
CDK falls back to Docker.

Requires the AWS CLI, `uv`, Node.js (for `npx aws-cdk`), and an account
bootstrapped with `cdk bootstrap`. Default region: `us-east-2`.

## Try it in a browser

```bash
scripts/deploy.sh                                   # writes cdk-outputs.json
uv run python scripts/create_test_members.py        # prints a password once
uv run --extra ui streamlit run ui/app.py           # http://localhost:8501
```

The UI holds no AWS credentials. It signs members in with Cognito's public
`InitiateAuth` API and calls the Runtime with the member's access token and ID
token, as a production client would. The sidebar's identity test sends another
member's ID token with your access token; the agent should answer as if you
were signed out.

## Design references

This repository contains no code from either reference below. Both informed
the design only:

- The sample agent from Chetan Agrawal's AWS Bedrock AgentCore course
  (`awswithchetan/aws-ai-agentcore`), for the AgentCore Runtime, Gateway and
  Lambda shape.
- David Ryder's HPP AI Agent Suite (`virtualryder/healthcare_ai_agents`), for
  the payer domain.

## License

Apache License 2.0. See [LICENSE](LICENSE).
