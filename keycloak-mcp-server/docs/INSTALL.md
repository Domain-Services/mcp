# Install

Sibling deployment to `winfra-mcp-server`: same skeleton, same conventions, its
own pod. Read the "one design decision" section of the [README](../README.md)
first — this server never writes to Keycloak, so the install is mostly about
giving it *less* privilege than you might expect.

## 1. Create the read-only service account in RHBK

A confidential client with service accounts enabled, in the realm you point
`KEYCLOAK_REALM` at (typically `master` for a cross-realm account):

| Setting | Value |
|---|---|
| Client ID | `mcp-readonly` |
| Client authentication | On (confidential) |
| Service accounts roles | On |
| Standard flow | Off |
| Direct access grants | Off |

Then assign, in `realm-management` (or `<realm>-realm` in `master` for a
cross-realm account), **only**:

```
view-realm  view-clients  view-users  view-identity-providers
view-events          # optional: enables list_admin_events for drift forensics
query-clients  query-groups  query-realms  query-users
```

Never `manage-*`. The e2e suite proves every tool works with exactly this set.

Two consequences worth knowing before you file a bug:

- **Organizations need `manage-realm`.** Keycloak 26 has no read-only role for
  them, verified empirically (`view-realm`, `view-users` and `query-groups` all
  return 403; only `manage-realm` returns 200). The 6 organization operations
  return a clean "Forbidden" for a read-only account.

  If you use Organizations and want them readable, grant `manage-realm` **and
  understand what you bought**: that role also permits every configuration write
  in the realm, so the account stops being read-only. The same applies to
  `test_client_nodes_available`, which needs `manage-clients`. Our recommendation
  is to leave both unreachable rather than widen the account for two operations.
- **`view-clients` is enough to read client secrets** through the raw Admin API.
  The secret-bearing tools are blocked by default here, but the *token* retains
  the capability. Scope accordingly if that matters to your threat model.

## 2. Prepare the Terraform repository

The server owns no templates. It expects, in the repo at
`KEYCLOAK_TF_REPO_URL`:

```
templates/client.tf.tmpl          # one per proposable resource type
templates/client_scope.tf.tmpl
clients/<clientId>.tf             # rendered output, per KEYCLOAK_TF_DIR_PATTERN
client_scopes/<name>.tf
```

Placeholders are `{{ name }}`. Verify the server agrees with your layout before
deploying:

```bash
KEYCLOAK_TF_REPO_URL=<repo> KEYCLOAK_TF_REPO_PATH=/tmp/kc-tf \
KEYCLOAK_URL=https://rhbk.example.internal \
python -c "
from app.services.git_service import git_service
from app.tools.terraform import available_types, _read_template
from app.services.template_service import placeholders
print(git_service.clone_or_pull())
for t in available_types(): print(t, placeholders(_read_template(t)))
"
```

If the paths differ, they are environment variables
(`KEYCLOAK_TF_TEMPLATES_DIR`, `KEYCLOAK_TF_DIR_PATTERN`) — not a code change.

**Terraform does not recurse into subdirectories.** A root-level
`terraform apply` silently ignores `clients/*.tf` and reports "no changes".
Either keep everything at the repo root, or have the pipeline run per directory.

## 3. Build

```bash
docker build -t <registry>/keycloak-mcp-server:0.1.0 \
  --build-arg BASE_IMAGE=<registry>/python:3.12-slim \
  --build-arg PIP_INDEX_URL=https://<artifactory>/api/pypi/pypi/simple .
```

`git` is installed in the image: the write path is "commit a `.tf` and open a PR".

## 4. Deploy

```bash
helm upgrade --install keycloak-mcp helm/keycloak-mcp-server \
  --set image.repository=<registry>/keycloak-mcp-server \
  --set keycloak.url=https://rhbk.example.internal \
  --set keycloak.clientSecret=<secret> \
  --set terraform.repoUrl=https://bitbucket.example.internal/scm/IAM/keycloak-terraform.git \
  --set terraform.gitToken=<token> \
  --set bitbucket.baseUrl=https://bitbucket.example.internal \
  --set bitbucket.projectKey=IAM \
  --set bitbucket.repoSlug=keycloak-terraform \
  --set bitbucket.token=<token> \
  --set-file caBundleContents=/path/to/internal-ca.pem
```

Set `caBundleContents` to the CA that signed RHBK's certificate — it is mounted
and `KEYCLOAK_CA_BUNDLE` points at it. Do not reach for
`keycloak.verifyTls=false`; the server warns loudly at startup if you do, and an
unverified connection is where the client secret goes.

`route.enabled=true` exposes it through an OpenShift Route with edge TLS.

The pod runs non-root with a read-only root filesystem, so `/data/audit`,
`/data/keycloak-tf` and `/tmp` are `emptyDir` mounts. The Terraform checkout is
therefore re-cloned on restart, which is intended: no local state to drift.

## 5. Verify

```bash
oc logs deploy/keycloak-mcp-keycloak-mcp-server | head -20
```

Startup logs a config summary plus any validation warnings (missing credentials,
partial Bitbucket config, TLS verification off). Then call the `keycloak_health`
tool: it reports the realms the service account can actually see, the number of
read operations registered (148), and whether secret reads are enabled.

## Enabling direct writes (optional, off by default)

The server ships with no write tools registered. Turn a namespace on only when
you have a reason the Terraform PR path cannot serve:

```bash
helm upgrade --install keycloak-mcp helm/keycloak-mcp-server \
  --set writes.enabled=true \
  --set writes.session=true \      # logout, revoke session, brute-force unlock
  --set writes.user=true            # credential reset, enable/disable
```

Before you do:

1. **Grant the matching `manage-*` roles** to the service account. Nothing works
   otherwise, and the account is no longer read-only.
2. **Prefer the runtime namespaces.** `session` and `user` cover the operations
   Terraform genuinely cannot express. Opening `realm`, `client`, `role`, `idp`
   or `auth` reintroduces drift: a direct write there is reverted by the next
   `terraform apply`.
3. **Check what you exposed** — call `list_write_capabilities`, which is always
   available and reports every gate's state plus the full catalogue.

Each write still requires `dry_run=false` **and** `confirm=true`, and every
destructive operation additionally requires `confirm_target` to equal the
identifier of the thing being destroyed. Every call is written to the audit log.

## Local development

```bash
pip install -e ".[dev]"
pytest -q                          # 157 unit tests, no Docker needed
ruff check app/ tests/
keycloak-mcp-server                # stdio, for a local MCP client
```

End-to-end (needs Docker + Terraform; starts and seeds a throwaway Keycloak):

```bash
./tests/e2e/run_e2e.sh                                    # Keycloak 26.6
E2E_IMAGE=quay.io/keycloak/keycloak:26.7 ./tests/e2e/run_e2e.sh
```

Three suites run in sequence and each reports its own status:

1. **read + PR**, with every write gate closed — the shipped default;
2. **write gate**, with all gates open and a separate `mcp-writer` account;
3. **gate profile**, configured exactly as `values-writes-runtime.yaml`, proving
   it opens only `session` and `user`.

The suite reads the running server's version and **fails if it is not 26.6**, so
the claim is verified rather than assumed. RHBK X.Y is the same codebase and the
same Admin API as Keycloak X.Y — if you run RHBK in production, match the minor
version here and the coverage carries over. One caveat: RHBK may ship a feature
disabled that upstream enables, which is why the harness turns on `organization`
and `admin-fine-grained-authz:v1` explicitly.

Never point the e2e suite at a real instance — it writes to the realm it seeds,
and the write stage creates and deletes an entire realm.
