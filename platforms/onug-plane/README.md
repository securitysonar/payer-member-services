# ONUG Plane Platform: Agentic AI Overlay (AOMC) on DGX Spark / Local

**Status:** Scaffolded (M0 — designed for NVIDIA DGX Spark `linux/arm64` GB10 Grace Blackwell & air-gapped local/CI runs).

## Target Architecture
- **Deployment:** Multi-arch (`linux/arm64` + `linux/amd64`) Docker Compose / Kubernetes (`platforms/onug-plane/infra/`), deployable directly on DGX Spark or remotely over LAN/Tailscale (`DOCKER_HOST=ssh://<dgx-spark>`).
- **Local Inference:** Connects via OpenAI-compatible API to local DGX Spark inference (vLLM / NVIDIA NIM / NemoClaw / Nemotron) — zero cloud egress (`SSC-02` passes natively).
- **Identity & Attestation:** Local OIDC provider (Keycloak/Dex) with private/offline JWKS + optional custom CA bundle (`neptune_core.security.jwt_verifier`) + SPIFFE/SPIRE workload attestation.
- **Gateway & Policy (`SSC-06`):** Envoy / MCP Gateway + OPA or Cedar PDP in `ENFORCE` mode, with a **`controls-on` / `controls-off` toggle** matching `spark-aomc` so `prove_ssc07.py --platform onug-plane` demonstrates both failure modes and full remediation.
- **Isolated Backends (`SSC-08`):** 3 isolated tool containers (`claims`, `benefits`, `appeals`), each with its own PostgreSQL role and Row-Level Security (`member_id`).
- **Independent Audit (`SSC-14`):** Gateway logs streamed to MinIO with S3 Object Lock (WORM) that neither the agent nor backend containers can write, joined via `neptune_core.security.audit_join`.
