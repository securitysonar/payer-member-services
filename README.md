# Payer member services agent

A reference AI agent for a health plan's member services desk, built by
Security Sonar to test whether an end user's identity reaches the data an
agent reads on their behalf. It is the reference workload for the AgentCore
part of Security Sonar's agent platform research series, scored against the
Security Sonar Agent Platform Controls (SSC-01 to SSC-15) and the NIST AI RMF.

**Status:** M0, repository skeleton. No agent, backend or infrastructure yet.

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

## Layout

| Path | Contents |
|---|---|
| `agent/` | The agent (AgentCore Runtime) |
| `backend/lambdas/` | Claims and benefits services behind the tool gateway |
| `infra/` | Gateway, identity, IAM, logging and data infrastructure |
| `scripts/` | Deployment helpers and the SSC-07 proof runner |
| `tests/` | Unit tests |
| `docs/design/` | Design notes |

## Development

```bash
uv sync --extra dev
uv run pytest
uv run ruff check .
```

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
