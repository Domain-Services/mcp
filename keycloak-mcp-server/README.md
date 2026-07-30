# keycloak-mcp-server

MCP server for enterprise Keycloak / Red Hat Build of Keycloak, built to fit a
**Terraform + GitOps** operating model.

Developed and tested against **Keycloak 26.6**. The suite reads the running
server's version and fails if it is not 26.6, so the claim is verified rather
than assumed. RHBK X.Y is the same codebase and the same Admin API, so a 26.6
deployment of either is covered by these tests.

Sibling deployment to `winfra-mcp-server` — same skeleton (`app/config.py`,
`app/core/audit.py`, `app/services/git_service.py`, `app/services/bitbucket_service.py`),
different niche, its own pod.

## The one design decision

RHBK is owned by Terraform. Anything written straight to the Admin API is drift
that the next `terraform apply` reverts, so **out of the box this server cannot
write to Keycloak**:

- No write tool is registered with the MCP client under the default configuration.
- The client refuses any non-GET method unless `MCP_ENABLE_WRITES` is on.
- The service account needs `view-*` roles only, never `manage-*`.
- "Create a client" renders your Terraform template and opens a Bitbucket PR —
  the same thing a developer does by hand, minus the copy-paste.

A gated direct-write layer exists for Keycloaks that are not under GitOps, and
for the runtime operations Terraform cannot express. It is off unless an
operator turns it on, per namespace. See [Direct writes](#direct-writes-off-by-default).

This is why none of the three OSS servers were usable as-is (all three are
direct-write Admin API wrappers); what was worth keeping is noted at the bottom.

## Tools

**15 tools covering all 148 read operations of the Admin API (19 categories) plus
arbitrary Terraform resources.** The read surface is a catalog dispatched by one
tool rather than 148 tool schemas — 299 generated tools would cost ~40k context
tokens before you asked anything, and degrade the model's tool selection.

### Read-only (live RHBK)

| Tool | Purpose |
|---|---|
| `list_keycloak_operations` | Discover the 148 read operations, by category or search |
| `keycloak_read` | Run any of them: `operation` + `params` |
| `keycloak_health` | Connectivity + which realms the service account can see |
| `list_realms` / `list_clients` / `get_client` / `find_user` | Shortcuts for the constant questions |
| `resolve_client_uuid` | clientId → internal UUID, which most operations need |

Categories covered: `clients`, `client_scopes`, `protocol_mappers`,
`scope_mappings`, `roles`, `roles_by_id`, `client_role_mappings`, `users`,
`groups`, `realms`, `identity_providers`, `authentication`, `certificates`,
`key`, `component`, `organizations`, `attack_detection`,
`client_initial_access`, `client_registration_policy`.

### Terraform / GitOps (the write path)

| Tool | Purpose |
|---|---|
| `sync_terraform_repo` | Clone or pull the Terraform repo |
| `list_resource_templates` | Which resource types can be proposed |
| `describe_resource_template` | One template and the variables it requires |
| `render_resource_tf` | Preview the rendered `.tf` (with a diff) — no Git, no PR |
| `propose_change` | Render → branch → commit → push → Bitbucket PR |
| `propose_deletion` | Remove a resource's `.tf` via PR; requires `confirm=<name>` |
| `list_untracked_clients` | Drift: live clients with no `.tf`, and `.tf` not yet applied |

`propose_change` is `dry_run=True` by default: it returns the branch, target
path, rendered Terraform and a diff, and touches nothing. It reports a `mode` of
`create`, `update` (the file exists on the target branch) or `amend` (it exists
on an open proposal branch), and refuses to overwrite anything without
`allow_update=true`.

## Direct writes (off by default)

RHBK is owned by Terraform, so the supported way to change it is a pull request.
A gated direct-write layer exists for the two cases a PR cannot serve: a Keycloak
that is not under GitOps, and the operations Terraform genuinely cannot express
(session revocation, credential reset, brute-force unlock).

**It ships off.** With the default configuration the MCP client sees no write
tool at all — they are not registered, not merely refused, so a destructive tool
is never placed in front of the model. `list_write_capabilities` is always
available and reports what the gates *would* expose.

Three deliberate acts stand between a model and a mutation:

1. the operator sets `MCP_ENABLE_WRITES=true` **and** `MCP_ENABLE_WRITES_<NS>=true`;
2. the caller passes `dry_run=false` — the default returns the exact planned
   method, path and body and changes nothing;
3. the caller passes `confirm=true`, and for destructive operations
   `confirm_target` must equal the identifier of the thing being destroyed.

Independently, `KeycloakClient.request()` refuses any non-GET method when
`MCP_ENABLE_WRITES` is off, so a bug in a tool cannot mutate a server whose
operator never turned writes on.

**42 write tools across 9 namespaces** (16 destructive):

| Namespace | Tools | Enable with |
|---|---|---|
| `realm` | create/update/delete realm | `MCP_ENABLE_WRITES_REALM` |
| `user` | CRUD, enable/disable, password reset, realm-role grant/revoke, group add/remove | `MCP_ENABLE_WRITES_USER` |
| `group` | create, subgroup, delete, realm-role grant | `MCP_ENABLE_WRITES_GROUP` |
| `client` | create/update/delete, secret rotation, protocol mapper, default scope | `MCP_ENABLE_WRITES_CLIENT` |
| `role` | realm/client role create, delete, composites | `MCP_ENABLE_WRITES_ROLE` |
| `idp` | create/update/delete, mappers | `MCP_ENABLE_WRITES_IDP` |
| `auth` | flow create/delete, required actions | `MCP_ENABLE_WRITES_AUTH` |
| `session` | logout user, revoke session, realm-wide logout, brute-force unlock | `MCP_ENABLE_WRITES_SESSION` |
| `authz` | resources, permissions | `MCP_ENABLE_WRITES_AUTHZ` |

Two tested Helm profiles ship with the chart:

```bash
# Incident response: only what Terraform cannot express (session + user).
helm upgrade --install keycloak-mcp helm/keycloak-mcp-server \
  -f helm/keycloak-mcp-server/values-writes-runtime.yaml ...

# A Keycloak that is not under GitOps at all: every namespace.
helm upgrade --install keycloak-mcp helm/keycloak-mcp-server \
  -f helm/keycloak-mcp-server/values-writes-all.yaml ...
```

A unit test asserts the chart's namespace list matches the code's, that the
default profile ships every gate closed, and that the runtime profile opens only
`session` and `user` — so a namespace added in code cannot ship unreachable, and
the "off by default" promise cannot rot.

Two costs to weigh before opening a gate:

- **Drift returns.** A direct write to a resource Terraform owns is reverted by
  the next apply. The gate makes that a deliberate per-environment choice, not
  an accident — it does not prevent it. Prefer `propose_change` for anything
  with a Terraform template.
- **The service account needs `manage-*`** for any namespace you enable, which
  undoes the view-only posture the read suite proves.

## Secrets

Five catalog operations return live credential material — `get_client_secret`,
`get_rotated_client_secret`, `get_client_registration_access_token`,
`list_client_initial_access_tokens`, `list_user_credentials`. They are **blocked
by default** (`KEYCLOAK_ALLOW_SECRET_READS`), because reading one pastes a
production secret into the model's context and every transcript that touches it.
Independently, credential-bearing fields are redacted from *every* response, so
a client representation cannot leak its own `secret`.

Note that `view-clients` alone is enough to read client secrets through the raw
Admin API. Blocking the tools does not remove the capability from the token —
scope the service account accordingly.

## Resource types

The server does **not** own your templates. It reads them from the Terraform
repo: one `<resource_type>.tf.tmpl` per proposable type in
`KEYCLOAK_TF_TEMPLATES_DIR` (default `templates/`), rendered into
`KEYCLOAK_TF_DIR_PATTERN` (default `{resource_type}s/`, i.e. `clients/`,
`client_scopes/`, `identity_providers/`). Dropping in a new template makes a new
resource type proposable with **no code change here**.

Placeholders are `{{ name }}`; `describe_resource_template` reports the current
variable list, and rendering rejects a missing *or* unknown variable rather than
silently emitting a default. Values are substituted into HCL source, so quotes,
backslashes, newlines and `${...}` are rejected outright.

```hcl
resource "keycloak_openid_client" "{{ client_name }}" {
  realm_id            = "{{ realm }}"
  client_id           = "{{ client_name }}"
  valid_redirect_uris = ["{{ redirect_uri }}"]
}
```

Two conventions this assumes, both one-line changes in `app/tools/terraform.py`
if yours differ:

- **filename == resource name** (`list_untracked_clients` matches `.tf` stems
  against live `clientId`s);
- **Terraform runs per directory.** Terraform does not recurse into
  subdirectories — a root-level `terraform apply` silently ignores
  `clients/*.tf` and reports "no changes". Either keep everything at the repo
  root or have the pipeline run per directory. The e2e suite does the latter.

## Configuration

All via environment variables; see `app/config.py` for the full list and the
startup validation warnings. The essentials:

```
KEYCLOAK_URL=https://rhbk.example.internal     # https only — enforced, fails closed on http
KEYCLOAK_REALM=master                          # realm holding the service-account client
KEYCLOAK_CLIENT_ID=mcp-readonly
KEYCLOAK_CLIENT_SECRET=...
KEYCLOAK_CA_BUNDLE=/etc/pki/ca-trust/internal-ca.pem
KEYCLOAK_ALLOW_SECRET_READS=false              # see "Secrets" above

KEYCLOAK_TF_REPO_URL=https://bitbucket.example.internal/scm/IAM/keycloak-terraform.git
KEYCLOAK_TF_REPO_PATH=/data/keycloak-tf
KEYCLOAK_TF_TEMPLATES_DIR=templates
KEYCLOAK_TF_DIR_PATTERN={resource_type}s
GIT_TOKEN=...

BITBUCKET_BASE_URL=https://bitbucket.example.internal
BITBUCKET_PROJECT_KEY=IAM
BITBUCKET_REPO_SLUG=keycloak-terraform
BITBUCKET_TOKEN=...

MCP_TRANSPORT=stdio                            # streamable-http in the container
KEYCLOAK_AUDIT_LOG_PATH=/data/audit/keycloak-mcp-audit.jsonl
```

**Service account roles** — in `realm-management` (or `<realm>-realm` in master
for a cross-realm account), grant only: `view-realm`, `view-clients`,
`view-users`, `view-identity-providers`, and `view-events` if you want
`list_admin_events` for drift forensics. Never `manage-*`.

## Run

```bash
pip install -e ".[dev]"
pytest -q                          # unit: template rendering + input validation
keycloak-mcp-server                # stdio
MCP_TRANSPORT=streamable-http keycloak-mcp-server
```

## End-to-end tests

```bash
./tests/e2e/run_e2e.sh             # KEEP=1 to leave the container up
```

Requires Docker and Terraform. One command, self-contained, no external
services. It runs the whole GitOps loop for real:

1. **Reads** — starts **Keycloak 26.0 over TLS** (generated self-signed cert),
   seeds a `corp` realm, and a `mcp-readonly` service account holding **only
   `view-*` roles**. Then executes one representative operation in **every one
   of the 19 categories** against it.
2. **Writes** — proposes a new client, a changed client scope and a rotated
   signing certificate. A **fake Bitbucket Server PR API** runs in-process, so
   `bitbucket_service` exercises its real HTTP path against a real local git
   origin.
3. **GitOps** — merges the three PR branches and runs a real `terraform apply`
   (keycloak provider v5) against the same Keycloak, then verifies through the
   read tools that the client, scope and keystore are actually live.

In addition, a **catalog sweep** (`tests/e2e/catalog_sweep.py`) resolves real IDs
from the fixtures and calls the read operations, so a wrong path or a wrong
query-parameter wire name fails in CI rather than in production. Tally on
Keycloak 26.6, with `organization` and `admin-fine-grained-authz:v1` enabled:

| verdict | n | |
|---|---|---|
| **ok** | **135** | executed live, 2xx |
| notfound | 1 | `get_active_realm_key` — `/keys/active/{kty}` 404s for every value; a dead route in the upstream table |
| denied | 2 | `list_organizations` (needs `manage-realm`), `test_client_nodes_available` (needs `manage-clients`) |
| skipped | 10 | 5 secret-gated (covered by their own stage), 5 organization sub-operations |
| **BAD** | **0** | a request *we* built wrong — the only fatal verdict |

Nothing is silently dropped: an unexplained 404, 403 or unresolved fixture fails
the suite.

**Organizations need `manage-realm`.** Verified empirically: `view-realm`,
`view-users` and `query-groups` all return 403, only `manage-realm` returns 200.
A strictly read-only account therefore cannot use the 6 organization operations
on Keycloak 26 — granting `manage-realm` to read them would hand it full write
access to the realm.

The 5 secret-gated operations get their own stage: blocked with the flag off,
executing and still redacted with the flag on, blocked again afterwards.

**127 assertions, all passing on Keycloak 26.6.** All 15 tools go through the FastMCP in-process client — real dispatch, real
schemas. Beyond the happy path it asserts: HCL injection and path traversal are
rejected; missing *and* unknown template variables are rejected; secret-bearing
operations are blocked and client secrets redacted; `dry_run` writes nothing;
disallowed target branches and un-flagged overwrites are refused; re-proposing
an open PR amends it instead of opening a duplicate; the apply actually created
resources (not a "0 added" false pass); the checkout is left clean on `main`;
and no secret reaches the audit log.

### Version targeting

The suite pins Keycloak 26.6 and asserts the running server reports that
version, so a mismatched image fails loudly instead of quietly testing something
else. To try another version:

```bash
E2E_IMAGE=quay.io/keycloak/keycloak:26.7 ./tests/e2e/run_e2e.sh
```

The suite **writes** to the realm it seeds and the write stage creates and
deletes a whole realm, so point it only at a throwaway instance.

## What was taken from the three OSS servers

All three were surveyed from source, not READMEs:

- **ChristophEnglisch/keycloak-model-context-protocol** — TypeScript, **4 tools**
  (`create-user`, `delete-user`, `list-realms`, `list-users`), admin
  username+password. Nothing reusable.
- **sshaaf/keycloak-mcp-server** — Java/Quarkus. Exposes **1 MCP tool**,
  `executeKeycloakOperation(operation, paramsJson)`, dispatching a
  `KeycloakOperation` enum over ~68 service methods. Wrong stack, but two ideas
  carried over: the **dispatcher shape** (used here for the read catalog) and
  **per-user JWT auth**, which is the upgrade path in the TODO.
- **paoloamato2/keycloak-mcp-server** — Python, **299 generated tools** (148 GET,
  62 POST, 39 PUT, 50 DELETE). Its endpoint tables are the one genuinely reusable
  asset. The **GET entries were AST-extracted into `app/catalog/read_endpoints.json`**
  (data only — no upstream code is imported or vendored, and the 151 write
  endpoints were dropped at extraction). MIT, © 2026 Paolo Amato; attribution in
  `app/catalog/__init__.py`.

Extracting rather than adopting surfaced a bug inherited from that table: three
token-preview endpoints (`generate_example_access_token`, `_id_token`,
`_userinfo`) declared a `user_id` query parameter where Keycloak's wire name is
`userId`, so they 404 upstream. Fixed here, and a unit test now fails on any
snake_case query parameter.

None of the 299 covers drift against Terraform — that tool doesn't exist upstream
because none of them assume GitOps.

## Domain coverage

Under the PR-only model, "write" means "open a Terraform pull request".

| Domain | Read | Change |
|---|---|---|
| Realms | Full (37 ops) | `realm.tf.tmpl` |
| Clients (OIDC + SAML) | Full (33 ops) | `client.tf.tmpl`, `saml_client.tf.tmpl` |
| Client scopes | Full (10 ops) | `client_scope.tf.tmpl` |
| Protocol mappers | Full (14 ops) | `protocol_mapper.tf.tmpl` |
| Roles (realm + client, composites) | Full (38 ops) | `realm_role.tf.tmpl`, `client_role.tf.tmpl` |
| Scope mappings | Full (29 ops) | via role/scope templates |
| Groups (hierarchy, membership, roles) | Full (11 ops) | `group.tf.tmpl` |
| Users | Full (30 ops) | `user.tf.tmpl` (break-glass only) |
| Identity providers | Full (15 ops) | `identity_provider.tf.tmpl` |
| Authentication flows, required actions | Full (38 ops) | `authentication_flow.tf.tmpl`, `required_action.tf.tmpl` |
| Keys / certificates | Full (2 ops) | `certificate.tf.tmpl` |
| Authorization services | Full | `authorization.tf.tmpl` |
| Sessions | Read only | `session` gate: logout user, revoke session, realm-wide logout |
| Events / admin events | Read only | n/a — auditing is inherently read |
| Attack detection | Read only | `session` gate: `clear_user_brute_force` |

Templates live in [`examples/terraform-templates/`](examples/terraform-templates/)
— copy what you need into your Terraform repo. Every one is rendered by the e2e
suite and the self-contained ones are applied against a live Keycloak 26.6.

### Runtime operations Terraform cannot express

Session revocation, credential reset and brute-force unlock have no Terraform
representation — they are runtime state, not configuration. They live behind the
`session` and `user` write gates rather than the PR path, which is the narrow
exception the GitOps model needs for incident response. Everything that *is*
configuration should still go through `propose_change`.

## TODO

- Per-user token passthrough (sshaaf's model) as an alternative to the shared
  service account, once the MCP clients can supply a bearer token.
- `terraform plan` output in the PR description, once a runner is reachable.
