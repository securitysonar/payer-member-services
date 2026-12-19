# Neptune Healthcare: Multi-Platform Payer Member Services Agent

A reference AI agent for the member services desk of Neptune Healthcare, a
fictitious health plan, built by Security Sonar to test whether an end user's
identity reaches the data an agent reads on their behalf (`SSC-07`) with an
independent, tamper-evident audit join (`SSC-14`), scored against the Security
Sonar Agent Platform Controls (`SSC-01`–`SSC-15`) and NIST AI RMF 1.0.

All member, plan, and claims data is synthetic and shared from a single source
of truth in [`core/neptune_core/seed/`](core/neptune_core/seed/).

## Goal

Managed agent platforms make it easy to put an AI agent in front of customer
records. The hard question is whether the customer's identity is checked all
the way to the data, or whether the agent reads records with its own service
account and the only thing keeping one member out of another's claims is the
agent behaving.

This agent exists to answer that question the same way on every platform. It is
deliberately small: a signed-in member asks about their own claims and benefits
and can file an appeal on one of their own claims. Everything else is held
constant (the synthetic members, the tools, the attacks, the proof script) so
that differences in the results come from the platform's own controls, not
from the workload.

## Architecture

[![The payer member services agent, cloud-agnostic, with the Security Sonar Controls (SSC-01 to SSC-15) overlaid on each component](docs/architecture/overview.png)](docs/architecture/overview.svg)

The same shape on every platform: the member signs in, the agent calls a tool
gateway with the member's token (never its own identity), the tool backends
verify that token again and read only that member's records, and the gateway's
log goes to an audit record neither the agent nor the backends can write. Each
tag marks where a control sits, not whether a deployment passes it; results
are in [`evidence/`](evidence/). Platform diagrams:
[AWS](docs/aws/architecture/architecture.svg),
[Azure](docs/azure/architecture/architecture.md).

## The Agent Platform RMF series

This repository is the reference workload for the Agent Platform RMF series on
[securitysonar.com](https://securitysonar.com/research/). Each part deploys
this agent on one managed platform the way that platform intends it to be
built, with its own identity provider, gateway, policy engine, workload
identity and audit trail, runs the same assessment, publishes the scorecard,
and tears the deployment down.

| Part | Platform | Code |
|---|---|---|
| [Part 1](https://securitysonar.com/research/approving-ai-agents-faster-than-you-can-review-them/): the assessment and the fifteen controls | Platform-neutral | — |
| [Part 1.5](https://securitysonar.com/briefs/prove-the-members-identity-reaches-the-data/): brief for security leaders on identity reaching the data | Platform-neutral | — |
| Part 2 (coming) | AWS Bedrock AgentCore | [`platforms/aws/`](platforms/aws/) |
| Part 3 (coming) | Microsoft Foundry | [`platforms/azure/`](platforms/azure/) |
| Part 4 (planned) | Google Vertex AI | [`platforms/gcp/`](platforms/gcp/) |
| Part 5 (planned) | CrewAI on OCI | [`platforms/oci/`](platforms/oci/) |

`platforms/onug-plane/` is a self-hosted build of the same agent and is not yet
scheduled in the series.

## How the controls are judged

The Security Sonar Agent Platform Controls (`SSC-01` to `SSC-15`) map to the
four NIST AI RMF functions and are the same on every platform. Each control is
judged on two kinds of evidence:

- **In place:** the configuration that puts the control there, such as a
  policy engine attached in enforcing mode or a back end that accepts calls
  only through the gateway.
- **Holding:** a test or record that would look different if the control had
  failed, such as a request for another member's claim that comes back "not
  found", a direct call around the gateway that is refused, or an audit trail
  that accounts for every read.

A control counts as proven only when both exist. A read-only configuration scan
can decide five of the fifteen controls on its own; the rest need a code
review, a test, or a record someone has to produce. A scan can also be wrong in
both directions, passing a control that fails under test or warning on one that
holds, so every scorecard in the series says how each control was decided.

Two rules follow from that, and this repository is built around them:

- The holding evidence comes from outside the thing being tested. The SSC-07
  proof runs its attacks with no model in the loop, so a model that happens to
  refuse can't stand in for a control that would have stopped the request.
- The record has to be one the agent can't write. Every back-end read is joined
  to the platform's own gateway log, stored where neither the agent nor the
  back ends can change it, and a read with no matching gateway record is treated
  as a bypass.

The full catalog, with the evidence asked for under each control and the risk
score used to decide which agents to harden first, is in
[Part 1](https://securitysonar.com/research/approving-ai-agents-faster-than-you-can-review-them/).

The two kinds of evidence come from two repositories:

- **Configuration scan:** the read-only assessor in
  [`securitysonar/agent-platform-rmf-assessor`](https://github.com/securitysonar/agent-platform-rmf-assessor)
  (`rmf-assess aws`, `rmf-assess azure`). Its results for this workload are in
  `evidence/<platform>/assessor/`.
- **Proofs:** live tests against a deployment, kept in this repository because
  they create test users and send attacks. P1 (identity and audit, the SSC-07
  proof) is built on AWS and Azure; P2 (kill switch rehearsal), P3 (network
  containment) and P4 (prompt-attack measurement) are planned. Design:
  [`docs/proofs/design.md`](docs/proofs/design.md).

## Supported Platforms

| Platform | Status | IaC | Agent Runtime & Gateway | Evidence |
|---|---|---|---|---|
| [`aws`](platforms/aws/platform.json) | **Live-verified (31/31)** | AWS CDK (Python) | Bedrock AgentCore Runtime (Strands) + Gateway (Cedar `ENFORCE`) | [`evidence/aws/`](evidence/aws/ssc-07/README.md) |
| [`azure`](platforms/azure/platform.json) | **Live-verified (24/24)** | Azure Bicep | Microsoft Foundry Hosted Agent (protocol `2.0.0`, OBO) + APIM MCP + WORM Blob | [`evidence/azure/`](evidence/azure/ssc-07/README.md) |
| [`gcp`](platforms/gcp/README.md) | Scaffolded (M0) | Terraform | Vertex AI Agent Engine / Cloud Run (ADK) + Apigee/MCP Gateway | — |
| [`oci`](platforms/oci/README.md) | Scaffolded (M0) | Terraform (OCI) | OCI Generative AI Agents + OCI API Gateway + Functions + Retention Lock | — |
| [`onug-plane`](platforms/onug-plane/README.md) | Scaffolded (M0) | Docker Compose / K8s (`linux/arm64` DGX Spark) | Containerized Agent + Local DGX Spark inference + ONUG AOMC overlay (`controls-on`/`off`) | — |

## Repository Layout

```text
payer-member-services/
├── core/neptune_core/          # Cloud-agnostic seed data, domain logic, JWT verifier, ToolGuard, audit join, platform registry
├── platforms/
│   ├── aws/                    # Native AWS CDK, Lambdas, Strands agent, UI, deploy/destroy/prove scripts
│   ├── azure/                  # Native Azure Bicep, 3 Flex Function Apps, Foundry Hosted Agent, UI, deploy/destroy/prove scripts
│   ├── gcp/                    # GCP Vertex AI / ADK scaffold
│   ├── oci/                    # OCI GenAI Agents scaffold
│   └── onug-plane/             # ONUG AOMC overlay scaffold (NVIDIA DGX Spark ARM64 / air-gap capable)
├── scripts/
│   ├── prove_ssc07.py          # Unified SSC-07 dispatcher (`--list`, `--platform <name>`)
│   └── compare_evidence.py     # Side-by-side platform SSC-07 comparison table
├── evidence/{aws,azure,...}/   # Per-platform proof runs & RMF assessments
├── docs/
│   ├── architecture/           # Cloud-agnostic overview diagram with the SSC overlay
│   ├── {aws,azure}/            # Per-platform architecture/ (documents & diagrams) and design/ (backend design)
│   └── proofs/design.md        # Design for proofs P1–P4
└── tests/
    ├── core/                   # Cloud-agnostic tests (zero cloud SDKs required)
    └── platforms/{aws,azure}/  # Per-platform unit & IaC contract tests
```

## Quick Commands

```bash
# List discovered platforms and compare latest SSC-07 evidence
uv run python scripts/prove_ssc07.py --list
uv run python scripts/compare_evidence.py

# Run cloud-agnostic core tests (zero cloud SDKs required)
uv run --extra dev pytest tests/core

# Run all platform tests together (core + AWS + Azure)
uv run --all-extras pytest

# Lint all Python code and Azure Bicep templates
uv run --extra dev ruff check core platforms scripts tests
az bicep lint --file platforms/azure/infra/main.bicep

# Run live SSC-07 proof against a deployed platform
uv run --extra aws python scripts/prove_ssc07.py --platform aws
uv run --extra azure python scripts/prove_ssc07.py --platform azure
```

## Design references

This repository contains no code from either reference below. Both informed
the design only:

- The sample agent from Chetan Agrawal's AWS Bedrock AgentCore course
  (`awswithchetan/aws-ai-agentcore`), for the AgentCore Runtime, Gateway and
  Lambda shape of `platforms/aws/`.
- David Ryder's HPP AI Agent Suite (`virtualryder/healthcare_ai_agents`), for
  the payer domain.

## License

Apache License 2.0. See [LICENSE](LICENSE).
