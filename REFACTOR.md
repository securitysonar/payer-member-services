# Multi-Platform Refactor Notes & Architecture Decisions

**Branch:** `refactor/multi-platform` (PR #1)  
**Scope:** Consolidate `payer-member-services` (AWS Bedrock AgentCore) and `az-payer-member-services` (Azure & Microsoft Foundry) into one multi-platform reference repository supporting **AWS, Azure, GCP, OCI, and ONUG Plane (DGX Spark / AOMC)**.

---

## 1. Guiding Principle

> **Share the security contract, domain core, synthetic data, and proof rubric — keep each platform's security primitives and IaC native.**

Security Sonar's benchmark exists to evaluate **how each platform's native controls behave under identical zero-trust attacks** (`SSC-01`–`SSC-15`, primary v1 proof target `SSC-07` + `SSC-14`).

- **What MUST be shared (`core/neptune_core/`):**
  - Synthetic dataset (`members.json`, `plans.json`, `claims.json`) — single source of truth so cross-platform results are apples-to-apples.
  - Domain handlers (`list_claims`, `get_claim`, `get_benefits`, `submit_appeal`, `404` non-disclosure, `1..1000`-char appeal reason limits).
  - Policy-driven RS256 JWT verification (`TokenPolicy` + `JwtVerifier`).
  - Canonical default-deny `CoreToolGuard` (allowlist + undeclared argument stripping).
  - Platform-agnostic tamper-evident audit join engine (`evaluate_audit_join`).
  - Shared system prompt & limits (`SYSTEM_PROMPT`, `SIGN_IN`, `MAX_PROMPT`).
  - `PlatformAdapter` plugin discovery (`platform.json` + `adapter.py`).
- **What MUST stay native (`platforms/<name>/`):**
  - Infrastructure as Code (CDK for AWS, Bicep for Azure, Terraform for GCP/OCI, Docker Compose/Kubernetes for `onug-plane`). Agent platform features (AgentCore Cedar Policy Engine, APIM `2025-09-01-preview` MCP tools, Vertex Agent Engine) ship in native IaC months before cross-cloud wrappers.
  - Native IdP, gateway policy enforcement, workload identity, data-plane RBAC, and immutable audit sinks.

---

## 2. Repository Layout

```text
payer-member-services/
├── core/neptune_core/            # Cloud-agnostic Python package (zero cloud SDK imports)
│   ├── seed/                     # Single source of truth: members.json, plans.json, claims.json
│   ├── domain/                   # Pure business logic + MemberDataStore Protocol
│   ├── security/
│   │   ├── jwt_verifier.py       # Policy-driven RS256 JWKS verifier (cloud + air-gapped OIDC)
│   │   ├── tool_guard.py         # Canonical default-deny TOOLS allowlist & arg sanitizer
│   │   └── audit_join.py         # Platform-agnostic InvocationId/lambdaRequestId join engine
│   ├── agent/                    # Shared SYSTEM_PROMPT, SIGN_IN, MAX_PROMPT, MAX_TOOL_ROUNDS
│   └── proof/                    # PlatformInfo, PlatformAdapter Protocol, discover_platforms()
├── platforms/
│   ├── aws/                      # AWS Bedrock AgentCore (CDK, Strands, Lambdas, DynamoDB, CloudTrail)
│   ├── azure/                    # Azure & Microsoft Foundry (Bicep, Hosted Agent, Functions, Cosmos, WORM)
│   ├── gcp/                      # Scaffolded: Vertex AI Agent Engine / ADK (Terraform)
│   ├── oci/                      # Scaffolded: OCI Generative AI Agents (OCI Terraform)
│   └── onug-plane/               # Scaffolded: ONUG AOMC overlay on DGX Spark ARM64 / local
├── scripts/
│   ├── prove_ssc07.py            # Unified proof dispatcher (`--list`, `--platform <name>`)
│   └── compare_evidence.py       # Side-by-side Markdown scoreboard across platforms
├── evidence/{aws,azure,...}/     # Per-platform proof bundles & RMF assessments
├── docs/{aws,azure}/             # Per-platform architecture docs & diagrams
├── tests/
│   ├── core/                     # Runs with zero cloud SDKs installed
│   └── platforms/{aws,azure}/    # Isolated per-platform unit & IaC contract tests
└── pyproject.toml                # Isolated optional extras: [aws], [azure], [gcp], [oci], [onug], [ui], [dev]
```

---

## 3. Five-Platform Security Control Mapping (`SSC-07` & `SSC-14`)

| Hop / Control | `aws` (AgentCore) | `azure` (Foundry) | `gcp` (Vertex / ADK) | `oci` (OCI GenAI) | `onug-plane` (AOMC / DGX Spark) |
|---|---|---|---|---|---|
| **Status** | Live-verified (**31/31**) | Live-verified (**24/24**) | Scaffolded (M0) | Scaffolded (M0) | Scaffolded (M0) |
| **Native IaC** | AWS CDK (Python) | Azure Bicep | Terraform (Google) | Terraform (OCI) | Docker Compose / K8s (`linux/arm64` + `amd64`) |
| **Member IdP** | Cognito (`custom:member_id`, no self sign-up) | Entra ID (OBO, `extension_<appId>_member_id`, Free-tier compatible) | Identity Platform / OIDC (`member_id`) | OCI IAM Identity Domains (OIDC/JWT) | Local OIDC (Keycloak/Dex) + SPIFFE/SPIRE attestation |
| **Agent Runtime** | Bedrock AgentCore Runtime (Strands) | Foundry Hosted Agent (`protocol 2.0.0`, `@sha256` ACR) | Vertex AI Agent Engine / Cloud Run (ADK) | OCI GenAI Agents / Container Instances | Containerized Python Agent + local DGX Spark inference (vLLM / NIM / NemoClaw) |
| **MCP Gateway & Policy (`SSC-06`)** | AgentCore Gateway + Cedar (`ENFORCE`) | APIM Basic v2 native MCP Server + XML policy gate | Apigee / Cloud Run MCP + OPA or Cedar PDP | OCI API Gateway + Authorizer Function | Envoy / MCP Gateway + OPA or Cedar PDP (`controls-on`/`controls-off` toggle) |
| **Isolated Backends (`SSC-08`)** | 3 Lambdas + 3 IAM roles | 3 Flex Consumption Function Apps + 3 UAMIs + EasyAuth locked to `mi-apim` | 3 Cloud Run services + 3 Service Accounts | 3 OCI Functions + 3 Dynamic Groups / Policies | 3 isolated tool containers + per-service SPIFFE IDs / DB roles |
| **Data Store** | 4 DynamoDB on-demand tables | Cosmos DB Serverless (`disableLocalAuth: true`, container SQL RBAC) | Cloud Firestore (per-SA IAM) | OCI NoSQL / Autonomous JSON (Resource Principals) | PostgreSQL (per-service roles + RLS on `member_id`) |
| **Independent Audit (`SSC-14`)** | CloudTrail Data Events → S3 | APIM Diagnostic Settings → WORM Blob (`allowProtectedAppendWrites: true`) | Cloud Audit Logs → Bucket Lock GCS | OCI Audit / Service Connector Hub → Object Storage Retention Lock | Gateway audit sink → MinIO S3 Object Lock (WORM) |

---

## 4. Key Architecture Decisions

### A. Plugin Discovery & Zero-Touch Core (`platform.json` + `adapter.py`)
- Each platform under `platforms/<name>/` declares a `platform.json` manifest (stdlib JSON — no YAML parser dependency in `core/`) and an `adapter.py`.
- `scripts/prove_ssc07.py --platform <name>` and `scripts/compare_evidence.py` auto-discover every platform directory without modifying `core/` or root `scripts/`.
- Every platform's `deploy.sh` writes its own gitignored outputs file (`cdk-outputs.json` or `deploy-outputs.json`) so IaC stays native while downstream tooling remains uniform.

### B. Dependency & Test Isolation (Multi-Cloud in One `pytest` Run)
- **Zero-cloud `core/`:** `core/neptune_core/` depends only on `pyjwt[crypto]`. `uv run --extra dev pytest tests/core` runs with no AWS, Azure, GCP, or OCI SDKs installed.
- **Isolated `uv` extras:** `[aws]`, `[azure]`, `[gcp]`, `[oci]`, `[onug]`, `[ui]`, `[dev]` let developers or CI install one platform or all platforms (`uv sync --all-extras`).
- **No module/package name collisions:**
  - Core package: `neptune_core` (`core/neptune_core/`)
  - AWS agent & UI: `member_services` (`platforms/aws/agent/member_services/`), `client.py`
  - Azure agent & UI: `az_member_services` (`platforms/azure/agent/az_member_services/`), `az_client.py`
- **No environment variable cross-contamination:** Both `tests/platforms/aws/conftest.py` and `tests/platforms/azure/conftest.py` set `MEMBER_TOKEN_ISSUER`, `MEMBER_TOKEN_AUDIENCE`, and mock `jwks_client` strictly via `monkeypatch` inside per-directory autouse fixtures, so all **290 tests** (`core` + `aws` + `azure`) execute cleanly in a single `pytest` run.

### C. DGX Spark & `onug-plane` Design Requirements
Because `onug-plane` runs on an **NVIDIA DGX Spark (GB10 Grace Blackwell, `linux/arm64`)**:
1. **Air-gap & local OIDC support:** `neptune_core.security.jwt_verifier.TokenPolicy` supports explicit internal `jwks_uri` and custom `ca_bundle` with zero public-internet assumptions (`SSC-02` passes natively on DGX Spark).
2. **Multi-arch containers:** All `platforms/onug-plane/` Dockerfiles must target `linux/arm64` and `linux/amd64` with pure-Python/standard ARM64 wheels.
3. **OpenAI-compatible local inference:** Local DGX Spark endpoints (vLLM / NVIDIA NIM / NemoClaw / Nemotron) speak the same OpenAI tool-calling API as `platforms/azure/agent/az_member_services/app.py`, allowing clean reuse of the `ToolGuard`-gated model loop.
4. **Control-toggle benchmarking (`controls-on` vs. `controls-off`):** Matching `spark-aomc`, `platforms/onug-plane` will support running `prove_ssc07.py --platform onug-plane` with controls disabled (proving the test battery catches real failures) and enabled (producing a 100%-pass bundle directly comparable to AWS/Azure/GCP/OCI).
5. **Workstation-to-Spark deployment:** `platforms/onug-plane/scripts/deploy.sh` can run locally on the Spark or remotely over LAN/Tailscale via `DOCKER_HOST=ssh://<dgx-spark>`, writing reachable Spark endpoints to `deploy-outputs.onug-plane.json`.

---

## 5. Real-World Azure & Foundry Findings Captured During Live Deploy

These Azure/Foundry platform behaviors were verified against live Azure (`rg-az-payer-member-services`, `eastus2`) and baked into `platforms/azure/`:

1. **Foundry Hosted Agent `Authorization` stripping:** Foundry's front-end validates `Authorization` against `https://ai.azure.com` and strips it before container ingress. Hosted Agent container protocol **`2.0.0`** forwards `x-client-member-token` (`api://az-payer-agent`) cleanly into the container.
2. **Reserved Hosted Agent environment variable prefixes:** Foundry rejects any container env var starting with `AGENT_*` or `FOUNDRY_*` (`ValidationError`). We renamed them to `NEPTUNE_OBO_CLIENT_ID` and `NEPTUNE_MODEL_ENDPOINT` and added a regression assertion in `tests/platforms/azure/test_azure_agent_app.py`.
3. **CognitiveServices concurrent deployment race:** Creating a Foundry project and model deployment concurrently on the same `AIServices` account raises `RequestConflict`. Fixed with `dependsOn: [foundryProject]` on `modelDeployment` in `platforms/azure/infra/modules/foundry.bicep`.
4. **APIM native MCP Streamable HTTP path:** APIM (`apis@2025-09-01-preview`, `type: 'mcp'`) appends `/mcp` to the API's `path` (`https://<apim>.azure-api.net/mcp/member-services/mcp`).
5. **APIM diagnostic header logging & streaming safety:** `BackendResponseHeaders` is empty by default in `ApiManagementGatewayLogs`; `gateway.bicep` explicitly configures `azuremonitor` diagnostics for `x-ms-invocation-id`, `x-gateway-request-id`, `x-audit-oid`, `x-audit-uti` (never logging `Authorization` or `x-member-token`), and outbound policies never read `context.Response.Body` (which hangs MCP streaming).
6. **WORM Blob Storage + Azure Monitor Diagnostic Settings:** Diagnostic Settings writes append blobs (`PT1H.json`) to `insights-logs-apimanagementgatewaylogs` and `insights-logs-apimanagementgatewaymcplog`. Immutability policies MUST set **`allowProtectedAppendWrites: true`** or WORM blocks log delivery.
7. **Entra ID Free tenant alignment:** Directory extension optional claims (`extension_<appIdNoHyphens>_member_id` with `source: "user"` and `requestedAccessTokenVersion: 2`) work on Entra ID Free; ROPC is blocked by Security Defaults (replaced by MSAL device-code + local `.msal_cache/`); Entra Sign-In Logs export requires P1+ and is treated as optional.
8. **EasyAuth lockdown (`SSC-07`):** A 4th Entra app (`az-payer-functions-backend`) with `appRoleAssignmentRequired: true` and `Gateway.Invoke` assigned solely to `mi-apim` prevents other tenant principals (including `mi-agent`) from passing Function EasyAuth.
9. **Cosmos DB `disableLocalAuth: true` seeding & append-only appeals:** ARM `Owner` does not grant Cosmos SQL data-plane permissions (`data.bicep` assigns Built-in Data Contributor to `deployerPrincipalId` for seeding); custom SQL roles include `readMetadata`, and `Neptune Appeals Append Only` grants only `items/read` + `items/create` (omitting `replace`/`upsert`/`delete`).
10. **APIM tier upgrade path:** `BasicV2` works for v1 MCP + AI Gateway, but does not support VNet Integration or Inbound Private Endpoints — upgrade to `StandardV2` for v2 (`SSC-02`).

---

## 6. Follow-Up Checklist

- [ ] Review and merge PR #1 (`refactor/multi-platform` → `main`).
- [ ] Archive `securitysonar/az-payer-member-services` with a README pointer to `payer-member-services/platforms/azure`.
- [ ] Tear down ephemeral Azure lab (`platforms/azure/scripts/destroy.sh`) when finished testing to avoid idle APIM `BasicV2` hourly charges.
- [ ] Implement **`platforms/onug-plane/`** (DGX Spark `linux/arm64` Docker Compose: local OIDC, Envoy/MCP + OPA/Cedar with `controls-on`/`off`, 3 isolated containers, Postgres RLS, MinIO WORM, `adapter.py`).
- [ ] Implement **`platforms/gcp/`** (Terraform + Identity Platform + Vertex AI Agent Engine / ADK + Apigee/Cloud Run + Firestore + Bucket Lock GCS).
- [ ] Implement **`platforms/oci/`** (OCI Terraform + IAM Identity Domains + OCI GenAI Agents + API Gateway + 3 OCI Functions + NoSQL + Object Storage Retention Lock).
- [ ] Refactor `platforms/aws/` and `platforms/azure/` handlers over time to import `neptune_core.domain` and `neptune_core.security` directly once Lambda/Function/Docker bundling includes `core/neptune_core`.
