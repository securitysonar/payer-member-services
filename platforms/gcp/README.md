# GCP Platform: Vertex AI Agent Engine & Google ADK

**Status:** Scaffolded (M0 — ready for M1–M4 implementation against `core/neptune_core/`).

## Target Architecture
- **IaC:** Terraform (`platforms/gcp/infra/`)
- **Member IdP:** Google Cloud Identity Platform / OIDC with admin-assigned `member_id` claim
- **Agent Runtime:** Vertex AI Agent Engine (or Cloud Run container) running Google ADK + `neptune_core.security`
- **Gateway & Policy (`SSC-06`):** Apigee / Cloud Run MCP Gateway enforcing allowlist + `member_id`
- **Isolated Backends (`SSC-08`):** 3 Cloud Run services (`claims`, `benefits`, `appeals`), 3 dedicated Service Accounts
- **Data Store:** Cloud Firestore (`Members`, `Plans`, `Claims`, `Appeals`) using `neptune_core.seed`
- **Independent Audit (`SSC-14`):** Cloud Audit Logs routed to a Bucket Lock (WORM) GCS bucket, joined via `neptune_core.security.audit_join`
