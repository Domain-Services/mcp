# Security design

The threat this server is built against is not "an operator makes a mistake".
It is: **an MCP client, driven by a language model, is fed hostile text** — from
an nginx config, an access log, an upstream's error body — and tries to act on
it. Everything below assumes the client will eventually ask for something it
should not get.

## The three layers

Each layer assumes the others may be bypassed.

| Layer | Where | What it enforces |
|---|---|---|
| 1. Operation table | `app/services/ops.py` (this repo) | A fixed list of diagnostics. Client input is integers, enums, and identifiers that must already exist in the inventory. |
| 2. Forced command | `deploy/dispatcher/nginx-diag-dispatch` (on the target) | sshd runs it for every connection. Re-validates the same list. No shell, no PTY, no forwarding. |
| 3. Account permissions | the target's users, groups, ACLs, sudoers | What the account can reach at all, independent of any software. |

Layer 1 alone would be a single bug away from arbitrary command execution.
Layer 2 alone would still trust whatever the account can read. Layer 3 alone
gives no structure to what is run. The combination is what makes the posture
hold.

MCP annotations (`readOnlyHint` and friends) are **not** on that list. They are
hints a client may display. They enforce nothing.

## How client input is prevented from becoming a command

A client never supplies a hostname, username, credential, command, or path. It
supplies:

- `server_id` — looked up in the inventory; a miss is `NotFound`
- `log_id`, `upstream_id`, `cert_id`, `vhost_id` — same, all looked up
- integers (`max_lines`, `port`, `timeout`) — parsed and clamped to ceilings
- enums (`checks`, `scheme`, `status_class`) — matched against closed sets
- `since` — matched against a small closed grammar, not free text
- `contains` — never sent to the host at all; applied locally as a literal
  substring after the bounded read

Values that *do* reach a command line — a log path, a certificate path, an
approved upstream host — come from the inventory or from a policy check. They
are passed as **positional arguments to a fixed `sh -c` script**, never
interpolated into it, and `shlex.quote`d on top:

```python
["sh", "-c", 'tail -c "$1" -- "$3" | tail -n "$2"', "_", max_bytes, max_lines, path]
```

In dispatcher mode not even that crosses the wire — only an operation name and
its arguments, which the dispatcher re-parses against its own list.

`tests/test_ops_policy.py` asserts this: every operation, composed with hostile
input, and a structural test that no composed command anywhere in the table
contains a mutating verb.

## Choosing a privilege model

On a stock Debian/Ubuntu install the diagnostic account cannot read what it
needs:

| What | Typical ownership | Readable by a plain account? |
|---|---|---|
| `/etc/nginx/nginx.conf` | `root:root 0644` | usually yes |
| included site configs | `root:root 0644` | usually yes |
| `/var/log/nginx/*.log` | `root:adm 0640` | only via group `adm` |
| `/etc/letsencrypt/live/` | `root:root 0700` | no |
| socket owner in `ss` | — | root only |

There are two supported answers, in order of preference.

### Option A — no sudo at all (`privilege: none`)

Give the account the group and ACLs it needs, and nothing else:

```bash
useradd -r -s /bin/sh -m nginx-diag
usermod -aG adm nginx-diag                      # /var/log/nginx
setfacl -R -m u:nginx-diag:rX /etc/nginx        # configs
setfacl -R -m u:nginx-diag:rX /etc/nginx/ssl    # public certs only
setfacl -m u:nginx-diag:--- /etc/nginx/ssl/*.key   # explicitly not the keys
```

Then set `privilege: none` in the inventory. `nginx -T` may still fail if the
config references a file the account cannot open — that returns `AccessDenied`,
naming it, which is the correct outcome.

**This is the better posture.** Nothing runs as root at all.

### Option B — one root-owned wrapper (`privilege: sudo_wrapper`)

When `nginx -T` genuinely needs root, install
`deploy/dispatcher/nginx-diag` and the single sudoers entry in
`deploy/sudoers/nginx-mcp`:

```
nginx-diag ALL=(root) NOPASSWD: /usr/local/sbin/nginx-diag
```

The wrapper takes a fixed operation name and validated arguments. It re-checks
paths against approved roots **after** `readlink -f`, because it runs as root and
a symlink out of an approved root would otherwise be arbitrary file read.

#### What each wrapper operation can see

State this to whoever approves the deployment — it is the real blast radius:

| Operation | Can read |
|---|---|
| `nginx_dump_config` | **The entire effective configuration**, including any secret written into it: `proxy_set_header Authorization`, credentials in a `proxy_pass` URL, `auth_basic_user_file` paths. The most powerful operation here. |
| `nginx_test_config` | The same parse, but only diagnostics are returned. |
| `tail_log` | The tail of one file under `/var/log/nginx`. |
| `journal` | Journal entries for the nginx unit. |
| `cert_info` / `cert_chain` | Public certificate fields of one file under an approved certificate root. |

It cannot write, reload, restart, signal, read outside those roots, read
anything matching the key-material patterns, or run a caller-supplied command.

#### What must never be in that sudoers file

```
# NO — `nginx -c /any/file -T` is arbitrary root file read, and `nginx -s reload`
#      is service control. A wildcard on nginx is not a read-only grant.
nginx-diag ALL=(root) NOPASSWD: /usr/sbin/nginx *

# NO — `sudo sh` is a root shell. `sudo cat` reads /etc/shadow and every private
#      key on the host. `sudo tail /any/file` is the same read with extra steps.
nginx-diag ALL=(root) NOPASSWD: /bin/sh, /bin/cat, /usr/bin/tail
```

#### Verify the wrapper cannot be replaced

A root-owned script in a directory the diagnostic account can write to is a root
shell on request. Check the **whole path**:

```bash
ls -ld / /usr /usr/local /usr/local/sbin /usr/local/sbin/nginx-diag
# every one must be root-owned and not group- or world-writable
```

The Ansible playbook asserts this (`find ... -perm -0002 -o -perm -0020`) and
fails provisioning if it does not hold.

## Restricting the account itself

The forced command in `~nginx-diag/.ssh/authorized_keys`:

```
command="/usr/local/bin/nginx-diag-dispatch",no-pty,no-agent-forwarding,no-port-forwarding,no-user-rc,no-X11-forwarding ssh-ed25519 AAAA... nginx-mcp
```

With that, `ssh nginx-diag@host id` does not run `id` — sshd runs the dispatcher
and puts `id` in `$SSH_ORIGINAL_COMMAND`, where it fails the operation-name
check. The restrictions also remove the interactive shell, agent forwarding and
port forwarding, so a stolen key cannot be used to pivot.

Optionally harden further in `sshd_config`:

```
Match User nginx-diag
    ForceCommand /usr/local/bin/nginx-diag-dispatch
    PermitTTY no
    AllowTcpForwarding no
    AllowAgentForwarding no
    X11Forwarding no
    PermitOpen none
```

`ForceCommand` here beats `authorized_keys` because it cannot be removed by
anyone who gains write access to the account's home directory.

## Host-key verification

Strict, always. There is no `accept-new`, no `AutoAddPolicy`, and no
configuration value that turns it off — the inventory loader **rejects** any
`host_key_verification` other than `strict`. An unknown or changed key returns
`HostKeyMismatch` and the connection is refused.

Optionally pin the fingerprint in the inventory as well:

```bash
ssh-keyscan -t ed25519 host | ssh-keygen -lf -
```

Verify it out of band before adding it. "Out of band" means: not over the
connection you are trying to authenticate.

## Redaction, and what it does not cover

`app/core/redact.py` scrubs config text, log lines and audit details before they
leave the process — including before they reach this server's own logs, since
raw config reaches the logger on failure paths.

It catches: credentials in URLs, `Authorization`/`Cookie` headers, secret-named
directives and `proxy_set_header` values, configured sensitive query parameters,
JWTs, and PEM private-key bodies.

It **cannot** catch a secret with no naming signal — `set $x "hunter2";`, a bare
value in a custom log field, a password inside an upstream's free-text error
message. `tests/test_redact.py` asserts those gaps explicitly so the limitation
stays true in code and cannot quietly become an over-claim in prose.

`redacted: true` means scrubbing ran. It does not mean the output is certified
clean. Private keys are not redacted — they are never read.

## Network probes

A destination must be an approved `upstream` entry, on an approved port, with
that probe type in its `allow` list. A host found in the nginx configuration
still has to map to one: **discovery is not approval.**

- Cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`, and
  the rest) are refused unconditionally — an operator cannot approve them, and
  the check runs again on the *resolved* addresses, not just the name.
- An upstream may pin `expected_addresses`; if the name resolves elsewhere,
  probing stops.
- Private RFC1918 addresses are legitimate upstreams and fully supported.
  Approval governs, not address range.
- HTTP probing is off unless explicitly enabled per destination with an explicit
  path list. Redirects are reported, never followed — a redirect target has not
  been approved by anyone.

## HTTP deployment

This server ships **no authentication**. Over stdio that is fine: the client
owns the process. Over HTTP it is not — an unauthenticated endpoint publishes
read access to the configuration, logs and certificates of every host in the
inventory.

An HTTP deployment must have an authenticating proxy in front and an allowlist
of approved clients. The Helm chart's NetworkPolicy denies all ingress unless
`allowedNamespaces` is set, and its egress rule permits port 22 to the estate
with `169.254.169.254/32` excepted.

## Audit

One JSONL line per tool call: tool, `server_id`, sanitized parameters, duration,
status, error code, correlation id, and the requesting identity when the
transport supplies one. Read-only does not mean unaudited — an account that can
dump the effective config can read every upstream hostname in the estate.

## Reporting

Treat a way to make this server run an unlisted command, read outside the
approved roots, or return private-key material as a security bug, not a feature
request.
