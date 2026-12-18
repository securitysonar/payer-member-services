# OCI Platform: Oracle Cloud Infrastructure Generative AI Agents

**Status:** Scaffolded (M0 — ready for M1–M4 implementation against `core/neptune_core/`).

## Target Architecture
- **IaC:** Terraform (`platforms/oci/infra/` using the OCI provider)
- **Member IdP:** OCI IAM Identity Domains issuing RS256 OIDC JWTs with admin-assigned `member_id`
- **Agent Runtime:** OCI Generative AI Agents / OCI Container Instances + `neptune_core.security`
- **Gateway & Policy (`SSC-06`):** OCI API Gateway + Authorizer Function enforcing allowlist + `member_id`
- **Isolated Backends (`SSC-08`):** 3 OCI Functions (`claims`, `benefits`, `appeals`) with 3 Dynamic Groups / IAM policies
- **Data Store:** OCI NoSQL Database (or Autonomous JSON) authenticated via Resource Principals, seeded from `neptune_core.seed`
- **Independent Audit (`SSC-14`):** OCI Audit + Logging routed via Service Connector Hub to an Object Storage bucket with locked Retention Rules (WORM), joined via `neptune_core.security.audit_join`
