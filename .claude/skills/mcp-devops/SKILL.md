---
name: mcp-devops
description: Build, CI, and deploy conventions for the MCP servers in this monorepo — Dockerfile standards, Woodpecker pipeline, Helm/OpenShift deploy, air-gap builds, network policy. Use when building images, editing .woodpecker.yml, writing/reviewing Helm charts, deploying to OpenShift, or debugging a container/deploy issue for any server here.
---

# MCP monorepo DevOps

Reference artifacts: `winfra-mcp-server/Dockerfile` (multi-stage),
`keycloak-mcp-server/Dockerfile` (single-stage), `winfra-mcp-server/helm/`,
root `.woodpecker.yml`. Copy the closest one; don't invent.

## Image build (Docker)

- Base: `python:3.12-slim`, always behind `ARG BASE_IMAGE` and `ARG PIP_INDEX_URL`
  so air-gapped builds can point at the internal registry/PyPI mirror:
  ```
  docker build -t <registry>/<name>:<ver> \
    --build-arg BASE_IMAGE=<registry>/python:3.12-slim \
    --build-arg PIP_INDEX_URL=https://<artifactory>/api/pypi/pypi/simple .
  ```
- Multi-stage ONLY when a C toolchain is needed (winfra's krb5/gssapi): build
  wheels in the builder, install `--no-index --find-links /wheels` in runtime,
  and **verify the compiled stack imports in the builder** so failure happens at
  build time, not as a silent runtime fallback.
- OpenShift restricted-v2 contract (both images follow it):
  - `useradd -r -u 1001 -g 0`, `USER 1001` — never assume the UID sticks;
    the SCC assigns an arbitrary UID in group 0.
  - `chgrp -R 0 && chmod -R g=u` on any dir the app touches.
  - `readOnlyRootFilesystem`-safe: writes only under mounted `/data` and `/tmp`.
- Port 8000, env-driven config only, healthcheck (keycloak) or rely on the
  chart's tcpSocket probe (winfra).
- `linux/amd64` target (`docker buildx build --platform linux/amd64`) — clusters
  are amd64, dev machines are Apple Silicon.

## CI (Woodpecker)

Root `.woodpecker.yml`, one step per server using `woodpeckerci/plugin-docker-buildx`,
gated on `when: path: "<name>-mcp-server/**"` — merge to `main` builds only the
changed server, tags `latest` + 8-char SHA. New server = copy a step, change the
three name fields. Secrets: `registry_user` / `registry_password`; `REGISTRY` env.

## Deploy (Helm / OpenShift / ArgoCD)

- Chart per server at `helm/<name>/`; values mirror the env vars in `app/config.py`
  (chart values → env vars → config, no other config channel).
- Credentials live in a Secret injected via `envFrom`; support `existingSecret`
  so ops can pre-create it (see winfra `psrp.existingSecret`).
- **Writes ship disabled** (`writes.enabled: false` + per-namespace flags).
  Enabling a write namespace is a values change, reviewed like code.
- The servers authenticate nobody themselves — a NetworkPolicy (`networkPolicy.from`
  peers) or an oauth-proxy in front of the Route is the auth boundary. Never expose
  the Route without one.
- Audit log is a mounted volume at `/data/audit` — persistent, not emptyDir,
  if the audit trail matters in that environment.
- GitOps: `winfra-mcp-server/deploy/argocd/` holds the ArgoCD app; prefer syncing
  through it over `helm upgrade` by hand.

## Debugging quick refs

- `CrashLoopBackOff` right after start: usually a missing env var —
  check `app/config.py` for required vars vs the chart's rendered env.
- Kerberos auth fails only in-cluster: image built without the `kerberos` extra
  (NTLM-only fallback) — the winfra builder-stage import check exists to catch this.
- Permission denied writing audit/tmp: volume not mounted or not group-0 writable.
- For cluster-level triage use the **oc-triage** skill; for GitOps drift, **gitops-diff**.

## Don'ts

- No `:latest` in Helm values — pin the tag CI produced.
- No config baked into the image; env only.
- No new base images or registries without the `BASE_IMAGE`/`PIP_INDEX_URL` args intact.
