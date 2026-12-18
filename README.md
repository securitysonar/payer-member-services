# Neptune Healthcare: Multi-Platform Payer Member Services Agent

A reference AI agent for the member services desk of Neptune Healthcare, a
fictitious health plan, built by Security Sonar to test whether an end user's
identity reaches the data an agent reads on their behalf (`SSC-07`) with an
independent, tamper-evident audit join (`SSC-14`), scored against the Security
Sonar Agent Platform Controls (`SSC-01`–`SSC-15`) and NIST AI RMF 1.0.

All member, plan, and claims data is synthetic and shared from a single source
of truth in [`core/neptune_core/seed/`](core/neptune_core/seed/).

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
├── docs/{aws,azure}/           # Platform architecture documents & diagrams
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
