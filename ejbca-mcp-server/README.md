# ejbca-mcp-server

Read-only MCP server for an **EJBCA Community** PKI, over EJBCA's REST
interface. Answers the questions people actually ask a CA — *which CAs exist,
what is in this certificate, what expires next month, is this serial revoked* —
without giving an agent any way to change the PKI.

**Read-only is structural, not a setting.** No enrolment, renewal, revocation,
deletion or configuration tool is registered, none can be enabled by
configuration, the HTTP client refuses any method other than GET and POST, and
`tests/test_no_mutation.py` fails the build if that stops being true.

Verified end to end against **EJBCA CE 9.3.7**. See
[docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) for why REST was chosen over
SOAP/CLI/database, the per-tool compatibility table, what the live run found,
and what is still unverified.

> **Before anything works: enable the REST protocols.** EJBCA CE ships them
> disabled, and every endpoint answers 404 until you turn them on:
>
> ```bash
> ejbca.sh config protocols enable --name "REST CA Management"
> ejbca.sh config protocols enable --name "REST Certificate Management"
> ```
>
> `get_backend_info` tells you which ones this deployment is actually serving.

## Tools

| Tool | What it answers |
|---|---|
| `get_backend_info` | Which EJBCA this is, which REST resources it actually serves, which tools therefore work, and the active limits |
| `list_cas` | CAs visible to this administrator: id, name, subject/issuer DN, expiry |
| `get_ca_details` | One CA plus its parsed CA certificate and chain |
| `search_certificates` | Bounded search by free text, CA, status, profile or date window |
| `get_certificate_details` | One certificate by serial: subject, issuer, SANs, validity, key, fingerprint, optional PEM |
| `get_certificate_status` | Revoked? Expired? — reported separately, each naming its source |
| `list_expiring_certificates` | Certificates expiring within N days, with real offset paging |

Every tool returns the monorepo's standard envelope (same shape as
`winfra-mcp-server`, documented once in the server instructions):

```json
{"data": ..., "total": 12, "truncated": false, "errors": [],
 "target_server": "https://ejbca.example.internal:8443",
 "collected_at": "2026-09-16T10:00:00+00:00"}
```

- `total` is the row count **before** this server's caps — use it for "how
  many", never `len(data)`. For `list_expiring_certificates` it is EJBCA's own
  count for the whole window.
- `truncated` is true when a page was cut, here or by EJBCA; `notes` (an extra
  field this server adds) then says why and how to get the rest.
- `errors` rows are `{server, code, message}` with `code` one of `NotFound |
  AccessDenied | AuthenticationFailed | Unsupported | InvalidInput | Timeout |
  ConfigError | BackendFailure`. A failed call returns `data: null`; a partial
  one returns data *and* errors (e.g. revocation denied but expiry known).
- An empty list is a **successful** answer meaning "no matches".
  `Unsupported` means this EJBCA build lacks the endpoint — call
  `get_backend_info`.

## Install

```bash
cd ejbca-mcp-server
python -m venv venv && source venv/bin/activate
pip install -e ".[dev]"
cp .env.example .env     # fill in EJBCA_URL and the admin certificate paths
set -a && . ./.env && set +a
python server.py         # streamable-http on :8000/mcp (MCP_TRANSPORT=stdio for a local client)
pytest
```

Container (air-gapped build):

```bash
docker buildx build --platform linux/amd64 -t <registry>/ejbca-mcp-server:0.1.0 \
  --build-arg BASE_IMAGE=<registry>/python:3.12-slim \
  --build-arg PIP_INDEX_URL=https://<artifactory>/api/pypi/pypi/simple .
```

OpenShift:

```bash
oc create secret generic ejbca-mcp-admin \
  --from-file=admin.pem=mcp-readonly.pem \
  --from-file=admin.key=mcp-readonly.key

helm upgrade --install ejbca-mcp helm/ejbca-mcp-server \
  --set image.repository=<registry>/ejbca-mcp-server --set image.tag=0.1.0 \
  --set ejbca.url=https://ejbca.example.internal:8443 \
  --set admin.existingSecret=ejbca-mcp-admin \
  --set-file caBundleContents=ejbca-ca-bundle.pem
```

The chart exposes no authentication of its own — like the other servers here,
the boundary is a NetworkPolicy or an oauth-proxy in front of the Route. The
Route ships disabled.

## MCP client configuration

HTTP (as deployed):

```bash
claude mcp add --transport http ejbca http://localhost:8000/mcp
```

stdio (local, credentials from the environment):

```json
{
  "mcpServers": {
    "ejbca": {
      "command": "ejbca-mcp-server",
      "env": {
        "MCP_TRANSPORT": "stdio",
        "EJBCA_URL": "https://ejbca.example.internal:8443",
        "EJBCA_CLIENT_CERT": "/etc/pki/mcp/mcp-readonly.pem",
        "EJBCA_CLIENT_KEY": "/etc/pki/mcp/mcp-readonly.key",
        "EJBCA_CA_BUNDLE": "/etc/pki/mcp/ejbca-ca-bundle.pem"
      }
    }
  }
}
```

## Configuration

All configuration is environment variables; see [.env.example](.env.example)
for the annotated set. The ones that matter:

| Variable | Default | Meaning |
|---|---|---|
| `EJBCA_URL` | — | `https://host:8443`. `http://` is refused at startup |
| `EJBCA_REST_BASE_PATH` | `/ejbca/ejbca-rest-api` | REST context root |
| `EJBCA_CLIENT_CERT` / `EJBCA_CLIENT_KEY` | — | The administrator identity EJBCA authenticates |
| `EJBCA_CLIENT_KEY_PASSWORD` | — | Only for an encrypted key. Never logged |
| `EJBCA_OAUTH_TOKEN` | — | Bearer token instead of a client certificate |
| `EJBCA_CA_BUNDLE` | system trust | PEM of the CA that signed EJBCA's TLS certificate |
| `EJBCA_VERIFY_TLS` | `true` | Leave it on |
| `EJBCA_TIMEOUT` | `30` | Seconds |
| `MCP_MAX_RESULTS` | `200` | Row cap per response |
| `MCP_MAX_RESPONSE_BYTES` | `60000` | Byte cap per response |

Misconfiguration is reported, not hidden: warnings go to the log at startup and
appear in `get_backend_info` under `config_warnings`.

## Least privilege

Create a **dedicated** EJBCA administrator for this server — not an existing
superadmin — and give it view rules only:

- `/ca_functionality/view_certificate/`
- `/ca/<each CA it should see>/`
- `/ca_functionality/view_ca/` (for `list_cas` / `get_ca_details`)
- `/administrator` (needed to reach the administrative interfaces at all)

Grant nothing under `/ra_functionality/`, no `create_certificate`, no
`revoke_end_entity`, no `/ca_functionality/edit_*`. If a rule is missing, the
affected tool returns `AccessDenied` with the rule named — it does not fall back
to anything.

## What this server never returns or logs

Passwords, the OAuth token, the key passphrase, private keys, PKCS#12/PFX
material. The administrator private key is loaded straight into the TLS context
and never read back; `certparse` extracts public certificate fields only; a
failure to load the client certificate reports the exception *type* and file
name, never its arguments. `tests/test_config.py` and
`tests/test_certparse.py` assert this.

Everything EJBCA returns — subject DNs, SANs, usernames, profile names — is
text chosen by whoever requested the certificate. The server instructions tell
the model to treat it as data; nothing is ever interpolated into a command.

## Tests

```bash
pytest          # 64 tests, no network
ruff check app tests
```

The backend is faked at the HTTP exchange, so the tests cover the real status
mapping, JSON handling and certificate parsing: startup and tool discovery,
config validation and secret redaction, success/empty/denied/unsupported/
backend-failure paths, row and byte truncation with a pre-cap `total` and
accurate partial-result flags, input validation (non-hex serials, bad dates, unknown status values),
path encoding of DNs, and the read-only guarantee.

Fixtures encode the response shapes observed on a live EJBCA CE 9.3.7 — the
double-base64 `certificate` field in search results, the line-wrapped single
base64 in expiry results, and the expiry endpoint's nested body — rather than
the shapes the documentation implies.
