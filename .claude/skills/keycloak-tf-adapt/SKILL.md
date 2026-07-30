---
name: keycloak-tf-adapt
description: Adapt the keycloak-mcp-server Terraform PR write path to a new network/customer environment — Terraform repo setup, template adaptation, Bitbucket/Git wiring, env vars, air-gap provider mirror, and verification. Use when deploying keycloak-mcp-server to a new network, when Terraform PR tools fail, or when the user's Terraform repo layout/conventions differ from the defaults.
---

# Adapting keycloak-mcp Terraform to a network

## How the write path works (read this first)

There are NO direct Keycloak writes for configuration. A write tool renders a
`.tf` file from a template, commits it to a branch in the customer's Terraform
repo, and opens a Bitbucket PR. Humans review + merge; their existing Terraform
CI applies it. The server owns nothing in that repo — templates and layout live
in the **Terraform repo**, so conventions change without touching server code.

Flow: tool call → `template_service.render()` (regex `{{ placeholder }}`
substitution, no Jinja) → write to `{resource_type}s/<name>.tf` →
`git_service` commit on `keycloak/<...>` branch → `bitbucket_service` opens PR.

Runtime state (session revoke, password reset, unlock) is deliberately NOT
writable — see `examples/terraform-templates/README.md` for the full matrix.

## Adaptation checklist for a new network

Ask the user for (or discover): Terraform repo URL, Git host type, target
branch, repo layout, Keycloak URL/realm, and their `.tf` conventions.

### 1. Terraform repo

- `KEYCLOAK_TF_REPO_URL` — clone URL; `GIT_TOKEN` — token with push rights.
- `KEYCLOAK_TF_REPO_PATH` (default `/data/keycloak-tf`) — must be a mounted,
  writable volume in-cluster.
- Layout knobs, matched to THEIR repo, not ours:
  - `KEYCLOAK_TF_TEMPLATES_DIR` (default `templates/`)
  - `KEYCLOAK_TF_DIR_PATTERN` (default `{resource_type}s` → `clients/`, `groups/`…)
  - Convention the server assumes: **one resource per file**, file stem =
    resource name (`clients/payments-api.tf`) — `list_untracked_clients`
    depends on this. If their repo violates it, fix the repo or expect that
    tool to misreport.
- Branch policy: `KEYCLOAK_DEFAULT_TARGET_BRANCH`, `KEYCLOAK_ALLOWED_PR_TARGET_BRANCHES`,
  `KEYCLOAK_PROTECTED_BRANCHES` (default `main,master,production,prod`),
  `KEYCLOAK_BRANCH_PREFIX` (default `keycloak`).

### 2. Templates

- Copy the reference templates from
  `keycloak-mcp-server/examples/terraform-templates/` into the Terraform repo's
  templates dir, then adapt bodies to the network's conventions (access types,
  lifecycle blocks, module wrappers, provider aliases). Only the
  `{{ placeholder }}` names matter to the server; it reports them via
  `describe_resource_template`.
- Adding a resource type = dropping `<resource_type>.tf.tmpl` in that dir.
  No server change, no redeploy.

### 3. Bitbucket (or not)

- All four or none: `BITBUCKET_BASE_URL`, `BITBUCKET_PROJECT_KEY`,
  `BITBUCKET_REPO_SLUG`, `BITBUCKET_TOKEN` — partial config is a startup error.
- Network not on Bitbucket (GitLab/Gitea/GitHub Enterprise): the git
  commit+push path still works; PR creation lives in
  `app/services/bitbucket_service.py` — port that one service, keep its
  interface. Until then, tools can push the branch and the human opens the MR.

### 4. Keycloak side

- `KEYCLOAK_URL`, `KEYCLOAK_REALM`, `KEYCLOAK_CLIENT_ID`/`_SECRET`
  (service account with realm-admin *view* roles for reads).
- Private CA networks: `KEYCLOAK_CA_BUNDLE=/path/to/ca.pem` — never
  `KEYCLOAK_VERIFY_TLS=false` outside a lab.
- Writes stay off until reviewed: `MCP_ENABLE_WRITES=true` plus per-domain
  flags (`MCP_ENABLE_WRITES_CLIENT`, `_REALM`, `_GROUP`, …) — enable only the
  domains the customer signed off on.

### 5. Air-gap

- The Terraform repo's CI needs the `keycloak/keycloak` provider in the internal
  registry/mirror (`terraform providers mirror` + `.terraformrc`
  `provider_installation` block) — the MCP server itself never runs `terraform`,
  their CI does.
- Image build follows repo standard (`BASE_IMAGE`, `PIP_INDEX_URL` — see the
  **mcp-devops** skill).

### 6. Verify

1. Start server, check startup config summary log — it warns on missing
   `KEYCLOAK_TF_REPO_URL` / partial Bitbucket config.
2. `describe_resource_template` on a resource type → placeholders listed.
3. Propose a throwaway client on a test branch → confirm branch, file at
   `clients/<name>.tf`, and PR appear; confirm audit line in
   `/data/audit/keycloak-mcp-audit.jsonl`.
4. Merge in a sandbox and confirm their Terraform CI applies clean.

## Don'ts

- Don't put credentials or secrets in templates/`.tf` — a credential in Git is
  in every clone (this is why password reset is unsupported).
- Don't widen `KEYCLOAK_ALLOWED_PR_TARGET_BRANCHES` to protected branches.
- Don't fork templates inside this repo per customer — they belong in each
  network's Terraform repo.
