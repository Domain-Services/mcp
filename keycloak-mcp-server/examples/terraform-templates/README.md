# Reference Terraform templates

Copy the ones you need into your Terraform repo's `templates/` directory (or
whatever `KEYCLOAK_TF_TEMPLATES_DIR` points at). The server discovers whatever
is there — dropping in a new `<resource_type>.tf.tmpl` makes that resource type
proposable with **no code change**.

These are starting points shaped like the resources people actually raise PRs
for, not a schema dump. Adapt them to your conventions; the server only cares
about the `{{ placeholder }}` names, which it reports via
`describe_resource_template`.

Every template here is rendered and checked by the e2e suite, and the
self-contained ones are applied against a live Keycloak 26.6, so what ships is
known to work rather than merely plausible.

## Coverage by domain

| Domain | Template | Resource |
|---|---|---|
| Realm management | `realm.tf.tmpl` | `keycloak_realm` |
| Client management (OIDC) | `client.tf.tmpl` | `keycloak_openid_client` |
| Client management (SAML) | `saml_client.tf.tmpl` | `keycloak_saml_client` |
| Client scopes | `client_scope.tf.tmpl` | `keycloak_openid_client_scope` |
| Protocol mappers | `protocol_mapper.tf.tmpl` | `keycloak_openid_audience_protocol_mapper` |
| Role management (realm) | `realm_role.tf.tmpl` | `keycloak_role` |
| Role management (client) | `client_role.tf.tmpl` | `keycloak_role` |
| Group management | `group.tf.tmpl` | `keycloak_group` + `keycloak_group_roles` |
| Identity providers | `identity_provider.tf.tmpl` | `keycloak_oidc_identity_provider` |
| Authentication flows | `authentication_flow.tf.tmpl` | `keycloak_authentication_flow` + `_execution` |
| Required actions | `required_action.tf.tmpl` | `keycloak_required_action` |
| Keys / certificates | `certificate.tf.tmpl` | `keycloak_realm_keystore_rsa_generated` |
| Authorization services | `authorization.tf.tmpl` | resource + role policy + permission |
| Users (break-glass) | `user.tf.tmpl` | `keycloak_user` |

## What this model deliberately cannot do

Terraform manages *configuration*. Some Keycloak administration is *runtime
state*, which has no Terraform representation and therefore no PR:

| Operation | Status |
|---|---|
| Read sessions, events, admin events | **Supported** — read-only, via `keycloak_read` |
| Revoke a session / log a user out | Not available. Runtime state, not configuration. |
| Reset a password, set a temporary credential | Not available, and deliberately: a credential in Git is a credential in every clone and CI log. |
| Unlock a brute-force-locked user | Not available. Read the lock status with `get_user_brute_force_status`. |
| Import/export a realm | Partially: `keycloak_realm` expresses the config. A full `.json` realm export is an Admin API operation, readable but not writable here. |

These are the cost of the PR-only model you chose — no drift is possible, but
neither is an out-of-band runtime action. If incident response needs them, the
options are `kcadm.sh` with a break-glass account, or adding a narrowly-scoped
gated write path for those specific operations (session revocation, credential
reset, unlock) while configuration stays in Terraform.

## Conventions the server assumes

- **One resource per file**, named after the resource: `clients/payments-api.tf`.
  `list_untracked_clients` matches `.tf` stems against live `clientId`s.
- **Rendered output goes to `{resource_type}s/`** by default
  (`KEYCLOAK_TF_DIR_PATTERN`), so `client_scope` → `client_scopes/`.
- **Terraform does not recurse into subdirectories.** A root-level
  `terraform apply` silently ignores `clients/*.tf` and reports "no changes".
  Run per directory, or keep everything at the root.
- **Never inline a secret.** `identity_provider.tf.tmpl` references
  `var.<alias>_client_secret` rather than taking the secret as a template value.
  The renderer rejects `${...}`, quotes and backslashes in values, so a secret
  cannot be smuggled in through a placeholder either.
