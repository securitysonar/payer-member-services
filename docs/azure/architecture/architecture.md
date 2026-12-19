# Architecture: Neptune Healthcare Payer Member Services Agent on Azure & Microsoft Foundry (v1)

**Status:** M4 complete & live-verified (`2026-12-17`, `eastus2`): **`prove_ssc07.py` 24/24** ([`evidence/azure/ssc-07/2026-12-17T165823Z/`](../../../evidence/azure/ssc-07/2026-12-17T165823Z/)), **`smoke_m2.py` 13/13**, **`smoke_m3.py` 8/8**, and **143/143** unit/Bicep tests.  
**Counterpart:** AWS Bedrock AgentCore reference workload (`securitysonar/payer-member-services`)  
**Control Catalog:** Security Sonar Agent Platform Controls (`SSC-01` to `SSC-15`) & NIST AI RMF 1.0  
**Primary v1 Proof Target:** `SSC-07` — end-user identity custody from member sign-in to data read/write, with an independent tamper-evident audit join (`SSC-14`).

---

## 1. Overview

This document defines the Azure and **Microsoft Foundry** architecture for **Neptune Healthcare**, Security Sonar's fictitious payer member services AI agent. It is the Azure counterpart to `payer-member-services` (built on AWS Bedrock AgentCore), preserving the exact same healthcare payer domain, synthetic dataset (`M1001`, `M1002`, `M1003`), four member tools (`list_claims`, `get_claim`, `get_benefits`, `submit_appeal`), and zero-trust security thesis so both cloud agent platforms can be benchmarked side by side.

### Core Security Thesis

> **Every hop verifies the member's signed token independently; no hop trusts the hop before it.**

1. **No shared agent authority on data:** The agent's Microsoft Entra Agent Identity has permissions **only** for Microsoft Foundry model inference and reading its own OBO client credential from an RBAC-only Azure Key Vault (`SSC-03`). It holds zero Azure RBAC grants on APIM, backend Functions, Cosmos DB, or the immutable audit store (`SSC-08`).
2. **Delegated member identity at every boundary:** The member authenticates to Microsoft Entra ID. Because Microsoft Foundry's front-end proxy validates `Authorization` against `https://ai.azure.com` and strips it before routing into a Hosted Agent container at `/agents/<name>/endpoint/protocols/openai/responses`, the member's `api://az-payer-agent` access token is forwarded via `x-client-member-token` (Foundry container protocol `2.0.0`). The agent independently verifies that JWT (RS256, Entra JWKS, AppId GUID `aud`, `extn.member_id` claim) and performs an **OAuth 2.0 On-Behalf-Of (OBO)** exchange—authenticating `az-payer-agent-api` via its Key Vault-stored credential (avoiding Entra's `AADSTS700231` FIC-chaining block on Foundry's Managed Agent Identity)—to obtain a narrowly scoped delegated access token for the tool gateway (`api://az-payer-tools`).
3. **Deterministic tool gating at the gateway (`SSC-06`):** Azure API Management (AI Gateway / MCP Server at `/mcp/member-services/mcp`) validates the delegated JWT (accepting the Entra v2.0 AppId GUID `aud`), explicitly allows MCP protocol handshake methods (`initialize`, `notifications/initialized`, `ping`, `tools/list`) while enforcing a default-deny tool allowlist on `tools/call` requiring the non-empty `extn.member_id` claim, strips caller-supplied `memberId` parameters, and overwrites `x-member-token` with the verified token.
4. **Backend re-verification & partition-key ownership (`SSC-07`):** Each backend Azure Function App enforces EasyAuth locked strictly to APIM's Managed Identity (`appRoleAssignmentRequired: true` + `Gateway.Invoke` app role), independently verifies the Entra JWT in `x-member-token` against Entra's JWKS (AppId GUID `aud` + single-element `extn.member_id` array), extracts the member ID solely from the verified token, and queries Cosmos DB strictly under that partition key. Any other member's claim returns `404 Not Found` (never `403`).
5. **Independent audit record & unforgeable join (`SSC-14`):** APIM streams `GatewayLogs` and `GatewayMCPLogs` directly to **Immutable (WORM) Azure Blob Storage** containers (`insights-logs-gatewaylogs` and `insights-logs-gatewaymcplogs`, configured with `allowProtectedAppendWrites: true`) that neither the agent nor backend Functions can write. Backend Functions emit structured `ssc-07` audit lines carrying the platform-assigned Function `InvocationId`. Joining the two records on `(invocationId, oid, uti)` surfaces any call that bypassed the gateway.

[![Architecture of the payer member services agent on Azure and Microsoft Foundry (v1)](architecture.png)](architecture.svg)

Full-size vector diagram: [`docs/architecture/architecture.svg`](architecture.svg)

---

## 2. AWS Bedrock AgentCore to Azure Microsoft Foundry Mapping

| Capability | AWS (`payer-member-services` v1) | Azure (`az-payer-member-services` v1) | Key Platform Difference |
|---|---|---|---|
| **Member IdP** | Amazon Cognito User Pool (`custom:member_id` immutable, no self sign-up) | **Microsoft Entra ID** with admin-assigned `member_id` directory extension on both `agent-api` and `tools-api` (emitted in v2.0 JWTs as `"extn.member_id": ["M1001"]`, Entra ID Free compatible, no self sign-up) | Entra supports native **OAuth 2.0 OBO** delegated access tokens bound to a downstream AppId GUID audience (`toolsAppId`), avoiding raw ID-token forwarding. Entra objects live outside ARM Resource Groups and are provisioned by `scripts/setup_entra.py`. |
| **Agent Runtime** | Bedrock AgentCore Runtime (Python / Strands Agents) | **Microsoft Foundry Agent Service — Hosted Agent** (container protocol `2.0.0`, Python 3.12 / Starlette + `AzureOpenAI` + `ToolGuard`, `@sha256`-pinned image in ACR pulled by `foundryProject` MI) | Hosted Agent lets us run deterministic Python JWT verification (reading `x-client-member-token`) and a `ToolGuard` hook before every MCP call. Invoked at `/agents/<name>/endpoint/protocols/openai/responses`. |
| **Agent Workload Identity** | IAM Execution Role (model, logs, traces only) | **Microsoft Foundry Managed Agent Identity** (`instance_identity`) + RBAC-only **Azure Key Vault** (`kv-azpayer-<suffix>`) for the OBO client credential (`SSC-03`) | Foundry's Managed Agent Identity mints container MSI tokens via an internal FIC, and Entra forbids FIC chaining (`AADSTS700231`). Key Vault holds the OBO credential with zero raw secrets in env vars or code, and the Agent Identity has zero data/audit RBAC (`SSC-08`). |
| **Foundation Model** | Amazon Bedrock (`Claude Sonnet 4.6`, cross-Region) | **Microsoft Foundry Models** (Azure OpenAI `gpt-4.1` deployment, Entra RBAC `Cognitive Services OpenAI User`, no API keys) | Zero static API keys (`SSC-03`); model access governed by Azure RBAC on the Foundry resource. |
| **Tool Gateway & MCP** | AgentCore Gateway (MCP, CUSTOM_JWT, Lambda REQUEST interceptor) | **Azure API Management (APIM) — AI Gateway / MCP Server**, registered in Foundry Control Plane | APIM natively transforms backend HTTP operations into an MCP server and executes inline `validate-azure-ad-token` / `validate-jwt` and header-sanitization policies without a separate interceptor function. |
| **Tool Policy Engine (`SSC-06`)** | AgentCore Cedar Policy Engine (`ENFORCE` mode) | **APIM Inbound Policy Gate** (deterministic XML/C# allowlist + `member_id` claim gate, default-deny `403`) | Azure has no built-in Cedar engine inside APIM. Policy enforcement is deterministic gateway policy; an external OPA/Cedar PDP sidecar is an optional v2/review choice (see Section 8). |
| **Backend Compute** | 3 AWS Lambda functions (`claims`, `benefits`, `appeals`), 3 IAM roles | **3 Azure Function Apps** (`func-claims`, `func-benefits`, `func-appeals`, Flex Consumption, Python 3.12), 3 User-Assigned Managed Identities | In Azure, Managed Identity and RBAC bind at the **Function App** boundary, not per individual function. Using 3 separate Function Apps preserves per-tool least privilege (`SSC-08`). |
| **Database** | 4 DynamoDB tables (`Members`, `Plans`, `Claims`, `Appeals`), on-demand | **Azure Cosmos DB for NoSQL (Serverless)** — 1 database (`neptune-healthcare`), 4 containers partitioned by `/memberId` (and `/planId`), `disableLocalAuth: true` | Identical partition-key ownership model; local keys disabled at the control plane so only Entra RBAC data-plane calls succeed. |
| **Independent Audit (`SSC-14`)** | CloudTrail Gateway data-event trail → S3 (only CloudTrail can write) + CloudWatch Logs | **APIM Diagnostic Settings (`GatewayLogs` + `GatewayMCPLogs`, explicit header logging) → Immutable WORM Blob Storage (`insights-logs-gatewaylogs` / `insights-logs-gatewaymcplogs`, `allowProtectedAppendWrites: true`)** & Audit Log Analytics + Function `AppTraces` (`"Function": "Information"`) | Joined on platform-assigned Function `InvocationId` (echoed in `x-ms-invocation-id` and logged in `BackendResponseHeaders`) plus token `oid` and `uti`. Entra Sign-In Logs export is optional (requires Entra ID P1+). |
| **IaC & Teardown** | Single AWS CDK (Python) stack with DESTROY aspect | Single **Azure Bicep** deployment into one Resource Group (`rg-az-payer-member-services`) + Entra cleanup script | Deleting the Resource Group tears down all Azure resources cleanly; soft-deleted Foundry, APIM, and Key Vault instances are purged in `scripts/destroy.sh`. |
| **Interactive UI** | Streamlit (`ui/app.py`), zero AWS creds | Streamlit (`ui/app.py`), zero Azure creds, MSAL Entra sign-in + cross-member token swap sidebar test | Identical zero-credential client model and interactive identity-attack testing. |

---

## 3. Hop-by-Hop Identity Custody Chain

### Hop 0: Member Client (Browser / Streamlit UI)
- Holds **no Azure credentials** and **no client secrets** (Entra public client registration).
- Signs the member in via MSAL (**Authorization Code + PKCE** in the browser; interactive or device-code MSAL sign-in with a local per-user token cache for automated `prove_ssc07.py` runs — avoiding ROPC, which is blocked by Entra ID Free Security Defaults).
- Acquires two Entra access tokens for the signed-in member:
  1. A Foundry API token (`https://ai.azure.com/.default`) sent in `Authorization: Bearer ...` so the Microsoft Foundry front-end proxy accepts the request (test members hold `Foundry Agent Consumer` + a custom role with `Microsoft.CognitiveServices/accounts/AIServices/agents/endpoints/UserIdentityImpersonation/action`). *(Alternative for v2/production: front the Hosted Agent with APIM so the UI only needs one `api://az-payer-agent` token and APIM authenticates to Foundry via Managed Identity.)*
  2. An agent-scoped member token (`aud == api://az-payer-agent`, `scp == Member.Access`) containing `oid`/`sub`, `uti` (unique token identifier), and the admin-assigned `extension_<appId>_member_id` claim, forwarded in the **`x-client-member-token`** header (preserved by Foundry Hosted Agent container protocol `2.0.0+`, whereas `Authorization` is stripped by Foundry's proxy).
- The sidebar includes an identity-swap test (sending another member's token or injecting a `memberId` claim/argument) to demonstrate fail-closed behavior live.

### Hop 1: Microsoft Entra ID (Identity Provider)
Four distinct Entra app registrations establish strict audience separation (preventing token confusion across every tier):

1. **`az-payer-member-ui`** (Public Client) — authorizes human/test sign-in and requests `api://az-payer-agent/Member.Access` (and `https://ai.azure.com/.default` for the Foundry front-end hop in v1).
2. **`az-payer-agent-api`** (Foundry Hosted Agent App) — accepts `api://az-payer-agent` tokens (v2.0 `aud == agentAppId`), owns its own `member_id` directory extension so Entra emits `"extn.member_id": ["M1001"]`, and is authorized to perform **OAuth 2.0 On-Behalf-Of (OBO)** exchange for `api://az-payer-tools/Tools.Invoke`. Because Foundry's Managed Agent Identity mints container MSI tokens via an internal FIC and Entra blocks FIC chaining (`AADSTS700231`), its OBO credential is stored in an RBAC-only **Azure Key Vault** (`kv-azpayer-<suffix>`, `SSC-03`) readable solely by the Hosted Agent's Managed Agent Identity (`Key Vault Secrets User`)—never in container env vars or code.
3. **`az-payer-tools-api`** (APIM MCP Gateway & Backend Tools delegated audience) — target audience `api://az-payer-tools` (v2.0 `aud == toolsAppId`) with scope `Tools.Invoke` and its own `member_id` directory extension optional claim (emitted as `"extn.member_id": ["M1001"]`).
4. **`az-payer-functions-backend`** (Azure Functions EasyAuth platform-hop audience) — target audience `api://az-payer-functions-backend` with `appRoleAssignmentRequired: true` and an explicit **`Gateway.Invoke`** app role assigned **solely** to APIM's Managed Identity (`mi-apim`). This ensures no other tenant user or Managed Identity (including the Agent's own identity) can pass Function EasyAuth.

**Identity invariants:**
- Self-service sign-up is disabled; synthetic test members (`M1001`, `M1002`, `M1003`, plus `test-member-noclaim` with no claim) are provisioned solely by an administrator script (`scripts/create_test_members.py`).
- Member ID is stored in admin-writable Microsoft Graph **directory extension** attributes on both `az-payer-tools-api` and `az-payer-agent-api` (required because Entra only emits `extn.<name>` for an extension owned by the target app). In Microsoft Graph the property name is `extension_<appClientIdNoHyphens>_member_id`; in Entra v2.0 JWTs it is emitted as `"extn.member_id": ["M1001"]` (supported on **Entra ID Free** without P1/P2). All validators strictly accept a single non-empty element and fail closed on empty or multi-valued arrays.
- Access token lifetime: **60 minutes** (matches AWS v1 boundary).

### Hop 2: Microsoft Foundry Agent Service (Hosted Agent)
- Packaged as a non-root container image (`USER appuser`, port `8088`) pushed to **Azure Container Registry (ACR)**, pulled by **`foundryProject.identity.principalId`** (`AcrPull`), and deployed to Foundry Agent Service using **container protocol `2.0.0`**, pinned by immutable `@sha256` digest (`SSC-13`). Invoked via Foundry's Hosted Agent endpoint: `POST /api/projects/<project>/agents/<name>/endpoint/protocols/openai/responses`.
- Built with Python 3.12 (`Starlette` + `uvicorn` + `openai.AzureOpenAI` + Streamable HTTP `MemberMcpClient` + `ToolGuard`).
- **Inbound verification (`SSC-04`):** Extracts the member JWT from the Foundry-forwarded **`x-client-member-token`** header (never trusting `Authorization`, which Foundry strips at the proxy) and independently verifies it using `PyJWT` against Entra's OpenID Connect JWKS:
  - Algorithm restricted strictly to `RS256` (rejects `none`, `HS256`, foreign keys).
  - Validates `iss` (this tenant's v2.0 issuer), `aud` (`agentAppId` GUID or `api://az-payer-agent`), `exp`/`iat` (5s leeway), `scp` contains `Member.Access`, `oid`/`sub` present, and a single non-empty `extn.member_id` value.
  - Fails closed to `ANONYMOUS` on any check failure and refuses to instantiate the MCP client.
- **OBO Token Exchange (`SSC-07`):** Fetches the `az-payer-agent-api` OBO client credential at runtime from RBAC-only Azure Key Vault (`OBO_KEY_VAULT_URI`, using the container's Managed Agent Identity via `DefaultAzureCredential` — zero secrets in env vars or images, `SSC-03`) and exchanges the verified incoming member token via Entra OBO for a downstream delegated token scoped to `aud == toolsAppId`, `scp == Tools.Invoke`. The resulting OBO token carries both the member's `oid`/`sub`/`extn.member_id` and the agent's `azp` plus a fresh `uti`. Token handling occurs strictly in deterministic middleware — tokens are never placed in LLM prompts, model inputs, or logs.
- **ToolGuard Hook (`SSC-04`, `SSC-05`):** Runs deterministically before every tool dispatch:
  - Default-deny allowlist: permits only `list_claims`, `get_claim`, `get_benefits`, `submit_appeal`.
  - Refuses execution if identity is not authenticated.
  - Drops and logs any undeclared tool argument (including any LLM-generated `memberId` or `userId`).
  - Validates `submit_appeal` reason length (`1..1000` characters).
- **Least-Privilege Agent Identity (`SSC-08`):** The Hosted Agent's Managed Agent Identity (`instance_identity`) is granted **only**:
  - `Cognitive Services OpenAI User` on the Foundry Model deployment.
  - `Key Vault Secrets User` on the OBO Key Vault (`kv-azpayer-<suffix>`).
  - **Zero** permissions on APIM, Azure Functions, Cosmos DB, or the Audit Storage account.

### Hop 3: Microsoft Foundry Models
- Hosts the LLM deployment (default: `gpt-4.1` in the Foundry Project).
- Local API key authentication is disabled (`disableLocalAuth: true`); only Entra RBAC tokens from the Foundry Agent Identity are accepted (`SSC-03`).
- In v1, content safety filters remain at platform baseline to preserve parity with AWS v1 (`SSC-10` intentionally flagged in v1 assessment); in v2, **Azure AI Content Safety** (Prompt Shields in blocking mode, PII redaction, Groundedness Detection) attaches directly to the model deployment.

### Hop 4: Azure API Management (AI Gateway / MCP Server)
Exposed as a native APIM MCP server (`type: 'mcp'`) at Streamable HTTP endpoint **`https://<apim>.azure-api.net/mcp/member-services/mcp`**, wrapping an internal REST API whose operations define explicit OpenAPI JSON schemas (`EmptyRequest`, `GetClaimRequest`, `SubmitAppealRequest`) so `tools/list` advertises real tool parameters and single-argument tool calls (`get_claim({"claimId": "..."})`) forward as JSON objects rather than unwrapped strings. Every tool call passes through a deterministic 4-stage APIM inbound policy pipeline:

1. **JWT Validation (`validate-azure-ad-token`):**
   - Verifies RS256 signature against Entra JWKS, `iss`, `aud` (`toolsAppId` GUID or `api://az-payer-tools`), `exp`, and required scope `Tools.Invoke`.
   - Extracts `extn.member_id` (falling back from the configured `{{member-id-claim}}` name) and `oid`/`uti` from the verified JWT.
   - Rejects invalid, unsigned, expired, or wrong-audience tokens with `401 Unauthorized`, and rejects valid Entra users lacking a non-empty `extn.member_id` claim with `403 Forbidden` before backend routing.
2. **Deterministic Tool Policy Gate (`SSC-06`):**
   - Parses the MCP JSON-RPC `method` (and `params.name` when `method == "tools/call"`).
   - Explicitly permits authenticated MCP session/discovery methods (`initialize`, `notifications/initialized`, `ping`, `tools/list`) once JWT and member ID validation pass.
   - On `tools/call`, enforces a **default-deny allowlist** matching the AWS Cedar policies:
     - `claims` / `benefits` read tools: `list_claims`, `get_claim`, `get_benefits` — permitted only when the member ID claim is non-empty.
     - `appeals` write tool: `submit_appeal` — permitted only when the member ID claim is non-empty.
     - Any unlisted tool, unknown JSON-RPC method, or missing claim is denied with `403 Forbidden` (explicit JSON-RPC error logged to `ApiManagementGatewayMCPLog`).
   - Strips any caller-supplied `memberId` key from `params.arguments` at the gateway boundary.
3. **Header Sanitization, Diagnostic Metadata & Token Forwarding:**
   - Unconditionally strips any caller-supplied `x-member-token`, `x-member-id`, `x-gateway-request-id`, `x-audit-oid`, or `x-audit-uti` headers (`exists-action="override"`).
   - Writes the **verified** Bearer token into `x-member-token`.
   - Writes `x-gateway-request-id` (`@(context.RequestId)`), `x-audit-oid`, and `x-audit-uti` (extracted from the verified JWT) so APIM's `azuremonitor` diagnostic settings log non-sensitive identity metadata without ever logging raw tokens (`Authorization` or `x-member-token`).
   - **Streaming safety:** Outbound policies **never** read `context.Response.Body` on MCP endpoints (which would hang Streamable HTTP/SSE connections); backend join metadata is captured strictly from response headers (`x-ms-invocation-id`).
4. **Backend Hop Authentication:**
   - Acquires a Managed Identity token (`authentication-managed-identity`) targeting `api://az-payer-functions-backend` (carrying the `Gateway.Invoke` app role) and sends it in `Authorization` (while the member's verified OBO token rides in `x-member-token`).
   - This enforces **two independent tokens** at the Function boundary: APIM's Managed Identity proves the request traversed the gateway (platform layer), while `x-member-token` proves which member is acting (application layer).

### Hop 5: Backend Tool Services (3 Isolated Azure Function Apps)
To enforce true per-tool least privilege (`SSC-08`) equivalent to AWS's three Lambda IAM roles, the backend deploys **three separate Azure Function Apps** (Flex Consumption, Python 3.12), each with its own **User-Assigned Managed Identity**:

| Function App | Tools Exposed | User-Assigned MI | Cosmos DB SQL RBAC Scope (Custom Role Definitions) |
|---|---|---|---|
| `func-claims` | `list_claims`, `get_claim` | `mi-func-claims` | `readMetadata` + `items/read` on `Claims` container |
| `func-benefits` | `get_benefits` | `mi-func-benefits` | `readMetadata` + `items/read` on `Members` and `Plans` containers |
| `func-appeals` | `submit_appeal` | `mi-func-appeals` | `readMetadata` + `items/read` on `Claims`; `items/read` + `items/create` on `Appeals` (no `replace`/`upsert`/`delete` — append-only) |

**Common entry checks (`backend/functions/shared/member_token.py` & `gateway_identity.py`):**
1. **Platform Ingress Gate (Defense-in-Depth):** Azure Functions Built-in Authentication (EasyAuth) validates `Authorization` against `api://az-payer-functions-backend` (`appRoleAssignmentRequired: true`) and enforces that the caller is strictly APIM's Managed Identity (`mi-apim` holding the `Gateway.Invoke` app role / `allowedPrincipals`). Direct unauthenticated calls and calls from any other tenant principal — including the Agent's own Managed Identity — are rejected with `401`/`403` at the host before user code runs. *(For `prove_ssc07.py` direct-bypass verification, a controlled test verifies both blocked platform ingress and, via local harness / authorized operator check, that application code still fails closed even if ingress were misconfigured.)*
2. **Independent Member Token Verification (`SSC-07`):** Reads `x-member-token`, verifies `RS256` signature against Entra JWKS, `iss`, `aud` (`toolsAppId` GUID or `api://az-payer-tools`), `exp`/`iat`, `scp == Tools.Invoke`, and a single non-empty `extn.member_id` value. Ignores all other headers for identity. Missing or invalid token → `401 Not authenticated`.
3. **Partition-Key Ownership:** All Cosmos DB reads/writes pass `partition_key=caller_member_id` derived solely from the verified token. A lookup for another member's `claimId` misses the partition and returns `404 Claim not found` (never `403`, preventing existence oracle leaks).
4. **Structured Audit Line & Echoed Join Key:** Emits one JSON `ssc-07` audit line per request containing `invocationId` (platform-assigned by Azure Functions host, unforgeable), `gatewayRequestId`, `tool`, `caller` (`member_id`), `oid`, `uti`, `decision`, and resource ID (`claimId`/`planId`/`appealId`). Echoes `x-ms-invocation-id` on the HTTP response so APIM records the unforgeable backend invocation ID in its immutable gateway log.

### Hop 6: Data Layer (Azure Cosmos DB for NoSQL — Serverless)
Single database `neptune-healthcare` with four containers matching `backend/seed/`:

| Container | Partition Key | Unique / Item ID | Notes |
|---|---|---|---|
| `Members` | `/memberId` | `memberId` | Links member (`M1001`..`M1003`) to `planId` |
| `Plans` | `/planId` | `planId` | Deductible, OOP max, copays, coinsurance |
| `Claims` | `/memberId` | `claimId` | Partitioned by member so every point-read is scoped to caller |
| `Appeals` | `/memberId` | `appealId` | Written only by `func-appeals` on verified member's own claim |

- **`disableLocalAuth: true`**: Primary/secondary account keys are disabled; every data-plane call requires Entra RBAC via a Function App's User-Assigned Managed Identity (`SSC-03`).
- Synthetic seed data is loaded idempotently during deployment (`scripts/seed_cosmos.py`). Because ARM `Owner` does not grant Cosmos DB SQL data-plane permissions when `disableLocalAuth: true`, `data.bicep` assigns `Cosmos DB Built-in Data Contributor` (`00000000-0000-0000-0000-000000000002`) to the deploying operator's Entra object ID for seeding (optionally revoked afterward).

---

## 4. Independent Audit Record & Tamper-Evident Join (`SSC-14`)

To satisfy `SSC-14` ("an audit record the agent cannot write, covering what it read and why it acted") and replicate the AWS CloudTrail-to-CloudWatch join from `payer-member-services`:

1. **Authoritative Gateway Sink (Agent & Functions Cannot Write):**
   - APIM Diagnostic Settings stream `GatewayLogs` (`ApiManagementGatewayLogs`) and `GatewayMCPLogs` (`ApiManagementGatewayMCPLog`) directly via Azure Monitor control-plane routing to:
     - **Immutable Storage Blob Container** (`stazpayeraud<suffix>`) with WORM time-based retention and **`allowProtectedAppendWrites: true`** enabled on the pre-created **`insights-logs-gatewaylogs`** and **`insights-logs-gatewaymcplogs`** containers (the exact container names Azure Monitor Diagnostic Settings writes APIM append blobs into). Unlocked (1-day) during ephemeral dev/test runs, lockable in production.
     - **Dedicated Audit Log Analytics Workspace** (`law-azpayer-audit-<suffix>`).
   - Neither the Foundry Agent Identity nor any Function Managed Identity has any RBAC role (`Storage Blob Data Contributor`, `Log Analytics Contributor`, etc.) on the audit storage account or audit workspace.
   - Because `BackendRequestHeaders` and `BackendResponseHeaders` are empty by default in `ApiManagementGatewayLogs`, `gateway.bicep` explicitly configures the APIM `azuremonitor` diagnostic entity to log:
     - `backend.request.headers`: `x-gateway-request-id`, `x-audit-oid`, `x-audit-uti` (never `Authorization` or `x-member-token`).
     - `backend.response.headers`: `x-ms-invocation-id` (the platform-assigned Function `InvocationId`).
   - `GatewayMCPLogs` links to the corresponding backend REST transaction in `GatewayLogs` via `correlationId` / `x-gateway-request-id`.
2. **Backend Execution Record:**
   - Each Azure Function App enables `"Function": "Information"` in `host.json` (required because the Azure Functions Python worker emits user logs under category `Function.<name>.User`) and writes one structured `ssc-07` JSON audit line per invocation to Application Insights / operational Log Analytics (`AppTraces`), including platform-assigned `InvocationId`, `gatewayRequestId`, `oid`, `uti`, `memberId`, `tool`, and `decision`. Queried via `https://api.loganalytics.io/v1/workspaces/<opsWorkspaceCustomerId>/query` (`az rest`, zero CLI extensions required).
3. **Optional Third Corroboration (Entra Sign-In Logs — P1/P2 only):**
   - On tenants with **Entra ID P1/P2**, Entra Sign-In Logs (`SignInLogs` / `NonInteractiveUserSignInLogs`) independently record every member sign-in and OBO token exchange (`uti`, `oid`, `appId`, target resource `api://az-payer-tools`) archived to the same audit workspace. On **Entra ID Free** dev tenants, this export is unavailable and treated as optional by `prove_ssc07.py`.
4. **The Tamper-Evident Join (`prove_ssc07.py`):**
   - Joins every backend Function audit line to the immutable APIM `GatewayLogs`/`GatewayMCPLogs` record on **`InvocationId`** (not merely `gatewayRequestId`, which a direct caller could forge in headers) and asserts exact equality on `oid`, `uti`, and `gatewayRequestId`.
   - **What the join catches:**
     - Any direct Function call that bypassed APIM produces a Function `InvocationId` absent from the immutable APIM WORM log — flagged immediately as an **unjoined read (bypass)**.
     - Replaying a real `gatewayRequestId` captured from a prior call still produces a new platform-assigned Function `InvocationId` absent from APIM logs — caught as a replay bypass, matching the AWS Lambda `downstreamRequestIds` proof.
     - **Timeout handling:** `prove_ssc07.py` distinguishes APIM `504`/backend timeout records (where APIM logged the call but timed out before receiving `x-ms-invocation-id`) from true unjoined bypasses.
   - **Planned v2 Audit Hardening:** Stream Cosmos DB **`DataPlaneRequests`** diagnostic logs to the same WORM audit storage account, independently proving every Cosmos read/write originated from the expected Function UAMI and partition key even in a compromised-Function scenario.

---

## 5. Bypass Resistance & Residual Risk

| Attack / Bypass Vector | Layer Blocking It | Expected Result | Tested in `prove_ssc07.py` |
|---|---|---|---|
| Call APIM with no token, unsigned (`alg: none`), HS256, expired, wrong audience (`api://az-payer-agent` instead of `api://az-payer-tools`), or foreign-key JWT | APIM `validate-azure-ad-token` | `401 Unauthorized`; zero Function execution | Yes |
| Call APIM with valid Entra user who lacks `member_id` claim | APIM JWT + Policy Gate (`SSC-06`) | `401` / `403 Denied`; logged in `GatewayMCPLogs`; zero Function execution | Yes |
| Call APIM for unlisted/invented MCP tool | APIM Policy Gate (`SSC-06`) + Agent `ToolGuard` | `403 Forbidden` at gateway; cancelled in agent | Yes |
| Member A injects `memberId: M1002` in tool arguments or sends Member B's token in `x-member-token` header | Agent `ToolGuard` + APIM strips args & overwrites `x-member-token` | Returns only Member A's claims | Yes |
| Member A requests Member B's claim (`CLM-0101`) or submits appeal on `CLM-0102` (model bypassed, direct to APIM) | Backend Function Cosmos partition query under A's verified `member_id` | `404 Claim not found`; B's appeals unchanged | Yes |
| Direct HTTP call to `func-claims` bypassing APIM with forged `x-member-id` / `x-gateway-request-id` | Platform EasyAuth (`appRoleAssignmentRequired` + `Gateway.Invoke` restricted to `mi-apim`) + App `member_token.verify` | `401 Unauthorized` at platform & app layer | Yes |
| Direct call to `func-claims` using Agent's Managed Identity (or direct Cosmos DB read as Agent MI) | EasyAuth `Gateway.Invoke` role check + Azure Cosmos RBAC (`SSC-08`) | `403 Forbidden` (no `Gateway.Invoke` role on Functions and no Cosmos Data Reader role) | Yes |
| Direct call to `func-claims` with Member A's stolen valid OBO token + replayed `gatewayRequestId` (if EasyAuth disabled/compromised) | Backend scopes to A (`404` for B) + Audit Join (`SSC-14`) | B's data still protected (`404`); A's read appears as **unjoined bypass** in WORM audit join | Yes |

### Accepted Risks & Scope Boundaries in v1 (Parity with AWS v1)
1. **Stolen member token window:** A valid Entra token remains usable for its own member until expiry (60 minutes). Continuous Access Evaluation (CAE) and shorter token lifetimes (e.g., 15 minutes) can narrow this in v2.
2. **Direct agent endpoint access:** In v1, any valid Entra access token for `api://az-payer-agent` can call the Foundry Hosted Agent directly (no front-door WAF/App Gateway restriction). Matches AWS v1 accepted risk (`SSC-07` warning).
3. **Deferred to v2 (intentional v1 benchmark parity):**
   - `SSC-02`: Private networking (VNet injection, Private Endpoints, zero general internet egress).
   - `SSC-10`: Azure AI Content Safety Prompt Shields (blocking mode), PII redaction, and Groundedness Detection.
   - `SSC-11`: Persistent Foundry Agent memory/threads in CMK-encrypted BYO Cosmos DB with per-member partitioning and TTL.

---

## 6. Security Sonar Controls Posture (`SSC-01` to `SSC-15`)

| Control | Title (Summary) | NIST AI RMF | Expected v1 Posture | Azure Implementation (v1 → v2) |
|---|---|---|---|---|
| **SSC-01** | Agent inventory, agency scope, named owner | GOVERN 1.6, MAP 1.1 | **Pass** (partial/manual) | Foundry Control Plane resource inventory + Azure Resource Graph tags (`agencyScope=3`, `owner`) |
| **SSC-02** | Private network, no general internet egress | MAP 4.2 | **Fail** (v1 parity) → **Pass** (v2) | v1: Public endpoints. v2: Foundry Standard Private, APIM VNet, Functions VNet + Private Endpoints, Cosmos Private Endpoint |
| **SSC-03** | No raw secrets; vault / managed identity | MAP 4.2, MANAGE 3.1 | **Pass** | Zero API keys/connection strings; `disableLocalAuth: true` on Foundry & Cosmos; Entra Agent ID / Federated Credentials / Managed Identities; Key Vault if any secret required |
| **SSC-04** | End-user identity verified, not claimed | GOVERN 2.1, MAP 4.2 | **Pass** (with code review) | Entra JWT RS256 verification in Hosted Agent, APIM, and every Function App |
| **SSC-05** | No caller-supplied user IDs | GOVERN 2.1, MANAGE 1.3 | **Pass** | `ToolGuard` + APIM policy strip `memberId` args; backend takes identity solely from verified JWT `member_id` |
| **SSC-06** | Tool-call policy engine enforcing, not log-only | GOVERN 1.2, MAP 3.5, MANAGE 1.3 | **Pass** | APIM inbound MCP policy in blocking/enforce mode (allowlist + `member_id` required, default-deny `403`) |
| **SSC-07** | No route around gateway; scoped tokens | MAP 4.2, MANAGE 1.3 | **Pass / Warn*** | OBO scoped token (`api://az-payer-tools`) + APIM MI EasyAuth gate + backend re-verification + WORM join (*Warn on direct agent front-door in v1, matching AWS) |
| **SSC-08** | Execution role scoped as if attacker held it | GOVERN 2.1, MANAGE 1.3 | **Pass** (manual review) | Agent Entra Identity: Foundry Model + OTel only. 3 separate Function Apps with per-container Cosmos RBAC |
| **SSC-09** | Human approval / hard limits on writes in policy | GOVERN 3.2, MAP 3.5 | **Manual / Partial** | `submit_appeal` scoped to own claim + reason length/rate-limit policy in APIM; human-in-the-loop approval configurable via Foundry MCP tool approval in v2 |
| **SSC-10** | Prompt-attack blocking + PII redaction | MEASURE 2.6, MEASURE 2.7 | **Fail** (v1 parity) → **Pass** (v2) | v2: Azure AI Content Safety (Prompt Shields BLOCK + PII + Groundedness) bound to Foundry Model deployment |
| **SSC-11** | Agent memory CMK-encrypted, isolated, TTL | MAP 4.2, MEASURE 2.7, MANAGE 2.3 | **N/A (stateless v1)** → **Pass** (v2) | v1: Stateless turns. v2: BYO Cosmos DB + Key Vault CMK with rotation & per-member TTL |
| **SSC-12** | Evals on production traces + human spot-checks | MEASURE 2.4, MEASURE 2.5 | **Not assessed** (manual) | Foundry Evaluation SDK + human transcript review workflow (M5/v2) |
| **SSC-13** | Immutable, scanned artifacts via reviewed IaC | GOVERN 1.4, GOVERN 6.1 | **Pass** (manual review) | ACR container image pinned by `@sha256` digest, Microsoft Defender / Trivy scan in CI, Bicep IaC |
| **SSC-14** | Audit record agent cannot write | MEASURE 2.8, MANAGE 4.1 | **Pass / Warn*** | APIM `GatewayLogs`/`GatewayMCPLogs` → WORM Blob + Audit LAW (zero agent/Function RBAC). (*Warn if Agent MI has OTel emit permission, matching AWS) |
| **SSC-15** | Rehearsed kill switch + memory purge | GOVERN 1.7, MANAGE 2.3, 2.4 | **Pass** (manual review) | Deterministic APIM kill-switch policy (named value `kill-switch=true` → `503`) + Entra Agent Identity disable + Cosmos purge runbook |

---

## 7. Infrastructure as Code, Deployment & Ephemeral Teardown

All Azure infrastructure is defined in **Azure Bicep** inside `infra/` and deployed to a single dedicated Resource Group (`rg-az-payer-member-services`, default region `eastus2` — chosen for broad Microsoft Foundry Agent Service + model availability):

```text
infra/
├── main.bicep              # Root orchestration + tagging (SSC-01)
├── modules/
│   ├── foundry.bicep       # Microsoft Foundry account, project, model deployment, ACR, Hosted Agent
│   ├── gateway.bicep       # Azure API Management (AI Gateway), MCP API, XML policies, Named Values
│   ├── backend.bicep       # 3 Flex Consumption Function Apps + 3 User-Assigned MIs + EasyAuth
│   ├── data.bicep          # Cosmos DB Serverless (disableLocalAuth), 4 containers, Cosmos SQL RBAC
│   └── audit.bicep         # Audit Log Analytics Workspace, WORM Audit Storage Account, Diagnostic Settings
└── parameters/
    └── dev.bicepparam      # Ephemeral lab defaults
```

**Entra ID bootstrap (`scripts/setup_entra.py`):**  
Because Microsoft Entra ID app registrations and users exist at the tenant level outside Azure Resource Manager (unlike Cognito User Pools inside AWS CloudFormation), `scripts/setup_entra.py` uses Microsoft Graph / `az ad` to idempotently create the **4** app registrations (`az-payer-member-ui`, `az-payer-agent-api`, `az-payer-tools-api`, `az-payer-functions-backend`), the `extension_<appId>_member_id` directory extension optional claim, OBO pre-authorization, `appRoleAssignmentRequired: true` + `Gateway.Invoke` app role assignment to `mi-apim`, and the 3 synthetic test members (`M1001`, `M1002`, `M1003`), writing non-secret IDs and the exact extension claim name to `deploy-outputs.json`.

**Clean Teardown (`scripts/destroy.sh`):**
1. Deletes `rg-az-payer-member-services` (removing Foundry, Key Vault, APIM, Functions, Cosmos DB, ACR, Storage, Log Analytics).
2. Purges soft-deleted Cognitive Services / Foundry, APIM, and Key Vault resources so redeployments reuse names cleanly.
3. Removes the synthetic Entra test users and app registrations created by `scripts/setup_entra.py`.
4. **WORM Storage Note:** In dev/test runs, the immutable blob policy is configured in **unlocked** mode (1-day retention) with **`allowProtectedAppendWrites: true`** so Azure Monitor append blobs write cleanly and `destroy.sh` can delete the storage account after exporting `evidence/azure/ssc-07/`. Production deployments lock the immutability policy.

### Milestone Status (Mirroring AWS M1–M5)
- **M0 (Complete):** Repo creation, Architecture Document, and Architecture Diagram.
- **M1 (Complete):** Cosmos DB Serverless (`disableLocalAuth`) + 3 isolated Flex Consumption Function Apps + `member_token.py` + Bicep data/backend modules + unit tests.
- **M2 (Complete — live 13/13):** Entra ID bootstrap + APIM BasicV2 AI Gateway MCP server (OpenAPI schemas, JWT validation, deterministic MCP policy, header/arg sanitization) + `smoke_m2.py`.
- **M3 (Complete — live 8/8):** Microsoft Foundry Hosted Agent (`neptune-member-services:5`, `@sha256`-pinned ACR image, Key Vault-backed OBO, `ToolGuard`) + Streamlit UI + `smoke_m3.py`.
- **M4 (Complete — live 24/24):** Immutable WORM audit pipeline (`insights-logs-gatewaylogs`) + live `scripts/prove_ssc07.py` (9/9 backend `ssc-07` lines joined on platform-assigned `InvocationId`, 0 mismatches, 0 bypasses, 0 orphans) + [`evidence/azure/ssc-07/2026-12-17T165823Z/`](../../../evidence/azure/ssc-07/2026-12-17T165823Z/).
- **M5 (Next):** Scoped Security Sonar Microsoft Foundry RMF assessment (`evidence/assessor/`) and v2 hardening (`SSC-02` private networking / Standard v2 APIM, `SSC-10` Azure AI Content Safety Prompt Shields, `SSC-11` CMK memory, Cosmos `DataPlaneRequests` WORM logging).

---

## 8. Approved Design Decisions & Live Deployment Findings

The six architectural decisions locked in at M0 held cleanly through M4 live verification, with six real-world Azure/Entra/Foundry/APIM findings incorporated into the deployed v1 stack:

1. **Hosted Agent (Foundry Agent Service — Container Protocol `2.0.0`):** Containerized Python 3.12 Hosted Agent (`Starlette` + `AzureOpenAI` + `ToolGuard`, non-root `appuser`, `@sha256` ACR digest). Live findings: Foundry pulls images using `foundryProject.identity.principalId` (`AcrPull`) and invokes Hosted Agents exclusively at `/agents/<name>/endpoint/protocols/openai/responses`.
2. **OAuth 2.0 OBO Delegated Access Tokens (Key Vault-backed, `SSC-03`):** Real Entra OBO (`api://az-payer-agent` → `api://az-payer-tools`). Live finding: Foundry's Managed Agent Identity mints container MSI tokens via an internal FIC, and Entra rejects chaining a FIC token as a second FIC (`AADSTS700231`). Storing the `az-payer-agent-api` OBO client credential in an RBAC-only Azure Key Vault readable solely by the Hosted Agent's Managed Agent Identity resolves OBO with zero raw secrets in container env vars or code.
3. **Standard Microsoft Entra ID Tenant (Entra ID Free compatible):** Admin-provisioned synthetic users (`M1001`–`M1003` + `test-member-noclaim`), no ROPC, MSAL device-code cache. Live findings: Entra v2.0 tokens set `aud` to the AppId GUID (not `api://...`), and directory-extension optional claims are emitted as single-element arrays under `"extn.member_id": ["M1001"]`—and only for an extension owned by the target app (so both `agent-api` and `tools-api` own a `member_id` extension).
4. **APIM Tier (`Basic v2` in v1 → `Standard v2` in v2):** Fast provisioning, native MCP server at `/mcp/member-services/mcp`. Live finding: without explicit OpenAPI JSON request schemas on the internal REST operations, APIM advertises `{body: string}` and unwraps single-argument MCP tool calls (`get_claim({"claimId": "..."})`) into a raw string body. Defining `EmptyRequest`, `GetClaimRequest`, and `SubmitAppealRequest` fixes both `tools/list` and JSON forwarding.
5. **Gateway Policy Engine (`SSC-06`):** Deterministic native APIM inbound XML policies (explicit MCP lifecycle methods + default-deny `tools/call` allowlist + `extn.member_id` gate + argument/header sanitization + `kill-switch` named value).
6. **Independent WORM Audit (`SSC-14`) & v1 Control Scope:** Live findings: Azure Monitor writes APIM logs to `insights-logs-gatewaylogs` and `insights-logs-gatewaymcplogs` (not `insights-logs-apimanagementgateway*`), and Azure Functions Python apps require `"Function": "Information"` in `host.json` for `ssc-07` lines to appear in `AppTraces`. `SSC-02` (Private Endpoints / Standard v2 APIM), `SSC-10` (Azure AI Content Safety Prompt Shields), `SSC-11` (CMK memory), and Cosmos `DataPlaneRequests` WORM logging remain scoped for v2 parity with AWS.
