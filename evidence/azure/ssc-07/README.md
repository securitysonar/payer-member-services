# SSC-07 & SSC-14 evidence (Azure & Microsoft Foundry)

Produced by [`platforms/azure/scripts/prove_ssc07.py`](../../../platforms/azure/scripts/prove_ssc07.py) against a
deployed `rg-az-payer-member-services` resource group. All data is synthetic.
No model is in the loop: every attack goes straight to the Azure API Management
MCP gateway or the backend Azure Function Apps so a model refusal cannot stand
in for a deterministic security control.

Tokens stay in memory (or gitignored `.msal_cache/`) and are never written to
evidence files; evidence records contain Entra `oid` and `uti` identifiers only.
The Azure subscription ID (`00000000-0000-0000-0000-000000000000`) and Entra
tenant ID (`11111111-1111-1111-1111-111111111111`) in `config.json` are
replaced with documentation placeholders; nothing else was changed. The
2026-12-17 run was redacted by hand; from 2026-12-18 the script redacts before
writing.

## Evidence bundle structure

Each run folder `evidence/azure/ssc-07/<YYYY-MM-DDTHHMMSSZ>/` holds:

- `summary.json` — run timestamp, resource group, MCP endpoint, WORM audit
  storage account, pass count, and synthetic `oid` → `memberId` map.
- `config.json` — live ARM configuration snapshot (Cosmos `disableLocalAuth`,
  WORM `allowProtectedAppendWrites`, Function EasyAuth settings, and `mi-agent`
  role assignments proving zero data/audit access).
- `checks.json` — every step 1–6 check with pass/fail status and observed value.
- `join.json` — backend Function `AppTraces` `ssc-07` lines joined to immutable
  WORM APIM `ApiManagementGatewayLogs` strictly on platform-assigned Function
  `InvocationId` (via `BackendResponseHeaders["x-ms-invocation-id"]`), plus any
  `mismatches`, `timeouts` (`504`), `bypasses` (unjoined reads/replays), and
  `upstream_refused` (`401`/`403`) records.

## Runs

| Run (UTC) | Result | Notes |
|---|---|---|
| `2026-12-17T165823Z` | **24/24** | Full 6-step SSC-07 & SSC-14 proof in `eastus2`: 24 immutable WORM APIM `GatewayLogs` records, 9/9 backend `ssc-07` lines joined on platform-assigned Function `InvocationId` (0 mismatches, 0 unjoined bypasses, 0 orphans), 6 upstream `401`/`403` refusals captured in WORM logs. |
| `2026-12-18T173641Z` | **24/24** | Rerun on a fresh redeploy (new resource group, new Foundry account, hosted agent version 1), after the assessor rewrite. 9/9 backend lines joined on `InvocationId` (0 mismatches, 0 unjoined bypasses, 0 orphans, 0 timeouts), 6 upstream `401`/`403` refusals in WORM logs. |

## Live findings (Azure / Entra ID / APIM)

- **Entra ID v2.0 `aud` is the AppId GUID, not the `api://` URI.** Access tokens requested for `api://az-payer-tools/Tools.Invoke` carry `ver: "2.0"` and `aud: "<toolsAppId>"`. APIM `<validate-azure-ad-token>` and backend `PyJWT` verifiers must accept the Application (client) ID GUID.
- **Entra ID v2.0 directory-extension optional claims emit as `extn.<name>` arrays.** Microsoft Graph stores `extension_<appIdNoHyphens>_member_id` as a string, but Entra v2.0 emits `"extn.member_id": ["M1001"]` inside the JWT. Validators must extract a single non-empty element and fail closed on empty or multi-valued arrays.
- **APIM MCP single-argument unwrapping without OpenAPI schemas.** Without explicit JSON schemas on the underlying REST operations, APIM exposes `{body: string}` and unwraps single-argument MCP tool calls (`{"claimId": "..."}`) into a raw string body rather than JSON. Defining explicit OpenAPI component schemas (`EmptyRequest`, `GetClaimRequest`, `SubmitAppealRequest`) resolves both `tools/list` schema discovery and JSON forwarding.
- **Azure Monitor APIM diagnostic blob container names.** Diagnostic Settings stream APIM `GatewayLogs` and `GatewayMCPLogs` into `insights-logs-gatewaylogs` and `insights-logs-gatewaymcplogs` (not `insights-logs-apimanagementgateway*`). WORM immutability policies (`allowProtectedAppendWrites: true`) must target those exact container names, and Azure Functions Python apps require `"Function": "Information"` in `host.json` so Python `INFO` audit records reach `AppTraces`.
- **Microsoft Foundry Hosted Agent OBO FIC chaining restriction (`AADSTS700231`).** Foundry's Managed Agent Identity (`instance_identity`) mints its container MSI token using an internal Federated Identity Credential; Entra ID forbids chaining a FIC-obtained token as a second FIC `client_assertion` against a custom OBO app registration (`az-payer-agent-api`). Storing the OBO client credential in an RBAC-only Azure Key Vault (`SSC-03`) readable solely by the Hosted Agent's Managed Agent Identity enables full OAuth 2.0 OBO (`api://az-payer-agent` → `api://az-payer-tools`) with zero raw secrets in container env vars or code. Also, Foundry pulls Hosted Agent images using `foundryProject.identity.principalId` (`AcrPull`) and routes Hosted Agent invocations exclusively through `/agents/<name>/endpoint/protocols/openai/responses`.
