# Winfra MCP Server

MCP server for searching and editing GPO XML source files with Git workflow tooling.

## New governance-focused capabilities

- Branch-aware workflow tools:
  - `gpo_create_feature_branch`
  - `gpo_commit_branch_changes`
  - `gpo_create_pull_request`
  - `gpo_submit_change_request`
- Protected branch guardrails for direct commits
- Optional hard disable of direct Git writes from MCP
- Internal backend API integration point for privileged actions
- Bitbucket Server / Data Center (on-prem) pull request creation
- JSONL audit event logging
- Internal backend API runtime (`gpo-backend-api`) for privileged write execution

## Key environment variables

| Variable | Purpose | Default |
|---|---|---|
| `GPO_REPO_PATH` | Local repository path | `/data/gpo-repo` |
| `GPO_REPO_URL` | Remote git URL | unset |
| `GIT_TOKEN` | Git HTTPS token | unset |
| `GPO_ALLOW_DIRECT_GIT_WRITES` | Allow direct MCP push/commit | `false` |
| `GPO_ENFORCE_BACKEND_BOUNDARY` | Block direct git writes and require backend change requests | `true` |
| `GPO_PROTECTED_BRANCHES` | Comma-separated protected branches | `main,master,production,prod` |
| `GPO_DEFAULT_TARGET_BRANCH` | Default PR target | `main` |
| `GPO_ALLOWED_PR_TARGET_BRANCHES` | Comma-separated allowed PR targets | `main` |
| `GPO_BACKEND_API_URL` | Internal privileged API base URL | unset |
| `GPO_BACKEND_API_TOKEN` | Backend API bearer token | unset |
| `GPO_BACKEND_API_HOST` | Backend API bind host | `127.0.0.1` |
| `GPO_BACKEND_API_PORT` | Backend API bind port | `8088` |
| `BITBUCKET_BASE_URL` | On-prem Bitbucket Server/DC base URL (e.g. `https://bitbucket.internal.example.com`) | unset |
| `BITBUCKET_PROJECT_KEY` | Bitbucket Server/DC project key (e.g. `GPO`) | unset |
| `BITBUCKET_REPO_SLUG` | Bitbucket repository slug | unset |
| `BITBUCKET_TOKEN` | Bitbucket HTTP access token / PAT (`Bearer`), or `user:app_password` (`Basic`) | unset |
| `GPO_AUDIT_LOG_PATH` | JSONL audit log file path | unset |
| `GPO_ENVIRONMENT` | Environment profile label | `production` |

## Recommended production mode

- Keep `GPO_ENFORCE_BACKEND_BOUNDARY=true`
- Keep `GPO_ALLOW_DIRECT_GIT_WRITES=false`
- Route all privileged writes via `gpo_submit_change_request`
- Keep Bitbucket and backend credentials in secret manager only
- Enforce branch protection and required approvals in Bitbucket

## Running services

- MCP server (orchestration only):
  - `winfra-mcp-server`
- Internal backend API (privileged writes):
  - `gpo-backend-api`

Backend endpoint used by MCP:
- `POST /v1/change-requests`
- Supported operation: `create_pr_change`

Backend health endpoint:
- `GET /healthz`

Cloud DC validation guidance:
- [docs/cloud-dc-validation-runbook.md](docs/cloud-dc-validation-runbook.md)
- Windows validation script: [scripts/windows/Validate-CloudDC-GPO.ps1](scripts/windows/Validate-CloudDC-GPO.ps1)
# gitopsgpo

## Live-domain namespaces (GPO / DHCP / DNS / DFS)

PSRP-backed tools for direct domain visibility, layered on `app/remoting/`
(shared envelope, cmdlet whitelist, multi-DC fan-out, write gate). Contract:
[docs/CONTRACT.md](docs/CONTRACT.md). Operator guide (Hebrew):
[docs/OPERATOR-GUIDE-HE.md](docs/OPERATOR-GUIDE-HE.md).

Every tool returns `{data, target_server, collected_at, truncated, errors[]}`;
errors are `NotFound | AccessDenied | Timeout | RemotingFailure | Unsupported`.
Domain-wide reads degrade gracefully — unreachable DCs appear in `errors[]`.

### Environment

| Variable | Purpose | Default |
|---|---|---|
| `AD_PSRP_USER` / `AD_PSRP_PASSWORD` | PSRP credentials | unset |
| `AD_PSRP_SSL` | WinRM over HTTPS (port 5986) | `false` |
| `AD_PSRP_AUTH` | WinRM auth protocol (`kerberos`, `negotiate`, `ntlm`, `credssp`, …) | `kerberos` |
| `AD_PSRP_ALLOW_NTLM` | Permit IP-address / bare-hostname targets (NTLM, no server-identity check) | `false` |
| `AD_PSRP_TIMEOUT` | Per-call timeout (s) | `60` |
| `AD_DEFAULT_SERVER` | Default DC/host for single-target reads | unset |
| `AD_DC_LIST` | Comma-separated DCs for fan-out (else auto-discovered) | unset |
| `AD_FANOUT_WORKERS` | Fan-out concurrency | `8` |
| `MCP_MAX_RESULTS` | Pagination cap | `500` |
| `MCP_ENABLE_WRITES` | Global write gate | `false` |
| `MCP_ENABLE_WRITES_GPO/DHCP/DNS/DFS` | Per-namespace gates (AND-ed with global) | `false` |

### GPO

Read: `gpo_list`, `gpo_get`, `gpo_links`, `gpo_unlinked`, `gpo_permissions`,
`gpo_search`, `gpo_diff`, `gpo_version_drift`, `gpo_rsop`, `gpo_inventory`.
Write (gated): `gpo_create`, `gpo_rename`, `gpo_set_registry_setting`,
`gpo_link`, `gpo_unlink`†, `gpo_set_link_order`, `gpo_set_enforced`,
`gpo_set_status`, `gpo_set_permissions`, `gpo_backup`, `gpo_restore`†,
`gpo_import`, `gpo_delete`†.

### DHCP

Read: `dhcp_list_servers`, `dhcp_list_scopes`, `dhcp_get_scope`,
`dhcp_scope_statistics`, `dhcp_list_leases`, `dhcp_list_reservations`,
`dhcp_list_options`, `dhcp_list_policies`, `dhcp_list_superscopes`,
`dhcp_failover_status`, `dhcp_server_health`.
Write (gated): `dhcp_add_reservation`, `dhcp_remove_reservation`†,
`dhcp_set_scope_state`, `dhcp_create_scope`, `dhcp_set_option`,
`dhcp_delete_lease`†, `dhcp_replicate_failover`.

### DNS

Read: `dns_list_servers`, `dns_list_zones`, `dns_get_zone`, `dns_list_records`,
`dns_query_record`, `dns_list_forwarders`, `dns_list_conditional_forwarders`,
`dns_conditional_forwarder_health`, `dns_zone_aging_scavenging`,
`dns_zone_transfer_settings`, `dns_delegations`, `dns_server_settings`,
`dns_zone_serial_drift`.
Write (gated): `dns_add_record`, `dns_update_record`, `dns_remove_record`†,
`dns_create_zone`, `dns_set_forwarders`, `dns_set_conditional_forwarder`,
`dns_set_scavenging`, `dns_clear_cache`.

### DFS

Read: `dfsn_list_namespaces`, `dfsn_get_namespace`, `dfsn_list_folders`,
`dfsn_list_folder_targets`, `dfsn_get_referral_settings`,
`dfsr_list_replication_groups`, `dfsr_list_members`, `dfsr_list_connections`,
`dfsr_list_replicated_folders`, `dfsr_backlog`, `dfsr_health`.
Write (gated): `dfsn_new_namespace`, `dfsn_add_folder`,
`dfsn_add_folder_target`, `dfsn_set_target_state`,
`dfsn_remove_folder_target`†, `dfsr_add_member`, `dfsr_add_connection`,
`dfsr_set_schedule`, `dfsr_force_sync`†.

† Destructive: requires `confirm` matching the target's name/GUID in addition
to `dry_run=false`.

Write tools are **not registered at all** when their gate is off — clients
cannot see them. `list_write_capabilities` (always on) reports the current
gate state and full catalog. Every write attempt is audit-logged (JSONL via
`GPO_AUDIT_LOG_PATH`). All writes default to `dry_run=true`, returning the
exact cmdlet + parameters that would execute. Writes are single-target only.
