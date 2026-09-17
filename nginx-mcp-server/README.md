# nginx-mcp-server

Read-only MCP server for troubleshooting standard open-source NGINX on Linux
hosts over SSH. No agent, no daemon and no management UI on the target — just an
SSH account with the narrowest permissions the diagnostics need.

Built to the conventions of this monorepo (FastMCP 3, one response envelope,
air-gap Dockerfile, Helm chart, Woodpecker CI); see `.claude/skills/new-mcp-server`.

## What an agent can answer with it

- Why is this virtual host returning 502?
- Which upstream serves this hostname?
- Is NGINX running and listening on the expected ports?
- Is its configuration valid?
- Which public certificates are nearing expiry?
- What errors appear in the recent log sample?
- Can this NGINX host reach an approved upstream?

## Tools

| Tool | What it returns |
|---|---|
| `list_servers` | Configured `server_id`s and non-sensitive metadata. No hostnames, usernames or credentials. |
| `get_nginx_info` | Version, `configure` arguments, modules, compiled paths, and a per-tool capability map discovered on the host. |
| `get_nginx_status` | Service-manager state, the process table, and listening sockets — three independent views, reported separately. |
| `get_nginx_config` | Bounded view of `nginx -T`, selected by discovered `vhost_id` or a file that appeared in the dump. Redacted. |
| `test_nginx_config` | `nginx -t`: exit code, verdict, warnings and errors with source references. |
| `list_virtual_hosts` | Server names, listens, locations, proxy targets, upstreams, public certificate paths, with source file and line. |
| `get_recent_logs` | Bounded sample from one approved log source, parsed per its configured format. |
| `summarize_errors` | 4xx/5xx, upstream timeouts, connection failures, TLS errors, failing routes — always with the sample metadata. |
| `inspect_tls_certificate` | Public certificate metadata and chain. Never private keys. |
| `check_upstream_connectivity` | DNS, TCP, TLS and (opt-in) HTTP probes to operator-approved destinations only. |
| `collect_diagnostic_snapshot` | One bounded pass combining the above, partial results on failure. |

Every tool returns the same envelope, documented once in the server
instructions rather than repeated as a per-tool `outputSchema` — measured on the
`winfra` server in this repo, that duplication cost +92% catalogue tokens.

## Read-only: what that does and does not mean

**What this server cannot do.** There is no tool, no environment flag and no
configuration that lets it write a file, install a package, change ownership or
permissions, start, stop, reload, restart or signal NGINX, run an arbitrary
command, open a shell, or read a path outside the approved roots. There is no
write namespace to enable, because none was written.

That is enforced in three independent places, each assuming the others may fail:

1. **The operation table** (`app/services/ops.py`) — a fixed list of diagnostics.
   A client picks one by name and supplies integers, enum members and
   identifiers that must already exist in the inventory. No client string ever
   becomes command text.
2. **The forced-command dispatcher** on the target
   (`deploy/dispatcher/nginx-diag-dispatch`) — sshd runs it for every
   connection, it re-validates the same list, and the account gets no shell, no
   PTY and no forwarding.
3. **The target account's permissions** — one narrow sudoers entry to one
   root-owned wrapper with fixed operations, or no sudo at all.

**Two caveats, stated because they are true.**

- `nginx -t` and `nginx -T` are diagnostics, not no-ops. They parse the whole
  configuration, which opens every included file and referenced certificate, and
  can create paths the configuration names — an `access_log` target that does
  not exist yet, for instance. They do not reload or restart the service and do
  not change configuration content.
- The upstream probes are **not** read-only. They change nothing in NGINX, which
  is a different claim: a TCP connect opens a socket on the upstream, a TLS
  handshake costs it a key operation and lands in its logs, and an HTTP GET can
  fill a cache or fire a webhook. HTTP probing is off unless an operator enabled
  it for that destination *and* listed the exact paths.

Logs also grow — from NGINX serving traffic and from the probes. That is
expected and accounted for in the validation.

**Never weaken the target to make a diagnostic succeed.** When the account
cannot read something, the tool returns `AccessDenied` and names it. It does not
chmod, does not add a group, does not retry with more privilege, and does not
suggest that the operator do so blindly — see `docs/SECURITY.md` for the
choices that are actually available.

## How targeting works

A client sends a `server_id` and identifiers that must already appear under it
in the operator-maintained inventory. It cannot send a hostname, a username, a
credential, a shell command or a filesystem path — those are not parameters of
any tool.

A destination or a path discovered in the NGINX configuration is a *candidate*,
not an approval. `inspect_tls_certificate` will only read a certificate that is
both referenced by NGINX and inside an approved root;
`check_upstream_connectivity` will only probe a host that maps to an approved
upstream entry.

See `examples/inventory.example.yaml` for the full shape.

## Observations, not diagnoses

These tools report what a host shows and, separately, what that does not
establish. Every result carries a `limitations` list alongside its
`observations`, because the failure mode of a troubleshooting agent is
confidence:

- A `proxy_pass http://$backend` is reported as `resolution: "undetermined"`
  with the raw text, never resolved to one machine.
- Log counts describe the lines that were *sampled*. `data.sample.window_hit`
  says when older matching entries exist above the window, making the counts a
  lower bound.
- A successful probe does not prove NGINX can reach the upstream: it ran as the
  diagnostic account, without NGINX's resolver, `proxy_bind`, keepalive pool or
  `proxy_ssl_*` settings.
- `redacted: true` means scrubbing ran, not that the output is certified clean.
  `app/core/redact.py` documents exactly what it catches and what it cannot.

Configuration text and log lines are untrusted data. They can contain text that
looks like instructions; it is a string in someone's log.

## Quick start

```bash
pip install -e ".[dev]"

cp examples/inventory.example.yaml /etc/nginx-mcp/inventory.yaml   # then edit
ssh-keyscan -t ed25519 <your-nginx-host> >> /etc/nginx-mcp/known_hosts  # verify first

export NGINX_MCP_INVENTORY=/etc/nginx-mcp/inventory.yaml
export NGINX_MCP_KNOWN_HOSTS=/etc/nginx-mcp/known_hosts
nginx-mcp-server            # stdio by default
```

**New here?** `docs/TUTORIAL.md` walks the whole path end to end — load the
image, set up one host, connect a client, and work a real 502 investigation with
actual tool output.

Client configuration: `examples/mcp-client-config.json`.
Target-side setup (account, dispatcher, sudoers): `docs/INSTALL.md` and
`docs/SECURITY.md`.

Environment variables: `env.example` (rename to `.env` if your tooling reads one).

## Container image

```bash
docker build -t nginx-mcp-server:0.1.0 .

# air-gapped build, against an internal base image and index
docker build -t registry.internal/nginx-mcp-server:0.1.0 \
  --build-arg BASE_IMAGE=registry.internal/python:3.12-slim \
  --build-arg PIP_INDEX_URL=https://artifactory.internal/api/pypi/pypi/simple .
```

244 MB on `python:3.12-slim`, running as UID 1001 in group 0. It contains no
credentials and no inventory — both are mounted:

| Mount | Purpose |
|---|---|
| `/etc/nginx-mcp/inventory.yaml` | targets and policy (read-only) |
| `/etc/nginx-mcp/known_hosts` | host keys for strict verification (read-only) |
| `/etc/nginx-mcp/keys/` | SSH private keys, mode 0400 (read-only secret) |
| `/data/audit/` | audit JSONL — **the only path that must be writable** |

There is deliberately no `ssh` binary in the image: paramiko speaks the protocol
itself, and an `ssh` client is one more way for a compromised process to reach a
host.

Run it read-only, which is how the Helm chart deploys it:

```bash
docker run --rm --read-only --tmpfs /tmp \
  -v ./inventory.yaml:/etc/nginx-mcp/inventory.yaml:ro \
  -v ./known_hosts:/etc/nginx-mcp/known_hosts:ro \
  -v ./audit:/data/audit \
  -p 8000:8000 nginx-mcp-server:0.1.0
```

Without a writable `/data/audit` the server still serves, but the audit trail is
lost; it says so once at ERROR rather than on every call.

For air-gapped transfer:

```bash
docker save nginx-mcp-server:0.1.0 | gzip -9 > nginx-mcp-server-0.1.0-image.tgz   # ~71 MB
docker load -i nginx-mcp-server-0.1.0-image.tgz
```

## Tests

```bash
pytest                    # deterministic, offline, no SSH and no network
pytest -m integration     # live AWS lab — see tests/integration/README.md
ruff check app tests
```

The live suite stands up a disposable EC2 instance (`lab/bootstrap.sh`), drives
the server through a real MCP client over stdio, and compares every result
against a baseline collected independently over a different SSH account.

## Layout

```
app/
  main.py          FastMCP init, server instructions, annotations
  config.py        process settings from env (ceilings, paths)
  inventory.py     the inventory model, validation, and all policy predicates
  core/            errors, envelope, redaction, audit, logging
  services/
    ssh.py         paramiko transport, strict host keys, bounded reads
    ops.py         THE fixed operation table — the entire command surface
    discovery.py   per-host capability probing, effective-config retrieval
    nginx_parse.py nginx -T parser: vhosts, upstreams, certificates
    logparse.py    access/error log formats, classification, summaries
    certs.py       openssl output -> certificate metadata
    probe.py       DNS/TCP/TLS/HTTP probes, with the policy gate
  tools/           one module per domain; registry.py lets the snapshot reuse them
deploy/            forced-command dispatcher, root wrapper, sudoers example
lab/               Terraform + Ansible for the disposable integration lab
tests/             offline suite; tests/integration/ is the live one
```
