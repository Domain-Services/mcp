# Tutorial — from the image tarball to a real 502 investigation

A hands-on walkthrough: load the image, set up one NGINX host, connect an MCP
client, and use it to answer "why is this virtual host returning 502?".

Every command and every output below is from the real integration run against a
stock Ubuntu 22.04 host running `nginx/1.18.0`. Nothing here is illustrative
pseudo-output.

**Time:** about 20 minutes for the first host, 5 for each one after.

---

## Contents

1. [What you have](#1-what-you-have)
2. [Load the image](#2-load-the-image)
3. [Prepare the NGINX host](#3-prepare-the-nginx-host)
4. [Prepare the server side](#4-prepare-the-server-side)
5. [Run it](#5-run-it)
6. [Connect a client](#6-connect-a-client)
7. [A real investigation: why is this vhost returning 502?](#7-a-real-investigation-why-is-this-vhost-returning-502)
8. [The other six questions](#8-the-other-six-questions)
9. [When something does not work](#9-when-something-does-not-work)
10. [Adding the second host](#10-adding-the-second-host)

---

## 1. What you have

```
nginx-mcp-server-0.1.0-image.tgz     71 MB   the container image, as a file
```

That tarball **is** the image — `docker save` serialised it out of the Docker
daemon. It contains no credentials, no inventory, and no `ssh` binary. Those are
all supplied at runtime.

Three things live outside the image and you will create them in this tutorial:

| What | Where it goes | Why it is not in the image |
|---|---|---|
| **Inventory** | `/etc/nginx-mcp/inventory.yaml` | It names your hosts. It is policy, and policy changes without rebuilding. |
| **known_hosts** | `/etc/nginx-mcp/known_hosts` | Host keys are per-estate and must be verified by you. |
| **SSH private key** | `/etc/nginx-mcp/keys/` | Never bake a credential into an image. |

---

## 2. Load the image

```bash
docker load -i nginx-mcp-server-0.1.0-image.tgz
```

```
Loaded image: nginx-mcp-server:0.1.0
```

Check it:

```bash
docker run --rm --entrypoint sh nginx-mcp-server:0.1.0 -c 'id; nginx-mcp-server --help 2>&1 | head -1'
```

```
uid=1001(mcp) gid=0(root) groups=0(root)
```

It runs as UID 1001 in group 0 — which is what makes it work under OpenShift's
`restricted-v2` SCC without modification.

> **Air-gapped, older Docker?** Docker 29 writes `docker save` in OCI layout.
> A pre-20.10 daemon cannot read that. Re-save with
> `docker save --format docker ... | gzip -9 > image.tgz` on a machine that has
> the image.

---

## 3. Prepare the NGINX host

This is the part people skip and then wonder why nothing works. It takes four
commands and gives you an account that **cannot** do anything but run a fixed
list of diagnostics.

Run these **on the NGINX host**, as root.

### 3.1 Create the diagnostic account

```bash
useradd -r -s /bin/sh -m nginx-diag
passwd -l nginx-diag          # no password login, ever
usermod -aG adm nginx-diag    # /var/log/nginx is 0640 root:adm
```

### 3.2 Install the dispatcher and the wrapper

Copy these two files from `deploy/dispatcher/` in this repo:

```bash
install -o root -g root -m 0755 nginx-diag-dispatch /usr/local/bin/
install -o root -g root -m 0755 nginx-diag          /usr/local/sbin/
```

Open **both** and set the roots at the top to match this host:

```sh
CONFIG_ROOTS="/etc/nginx"
LOG_ROOTS="/var/log/nginx"
CERT_ROOTS="/etc/nginx/ssl /etc/letsencrypt/live /etc/ssl/certs"
NGINX_BIN="/usr/sbin/nginx"
SERVICE_NAME="nginx"
```

These are duplicated on purpose. The dispatcher enforces them even if the MCP
server is compromised, and the wrapper enforces them even if the dispatcher is
bypassed.

### 3.3 Grant the one privilege it needs

On a stock install `nginx -T` needs root, because `nginx.conf` and the
certificates are root-only. Install the single sudoers rule:

```bash
install -o root -g root -m 0440 nginx-mcp /etc/sudoers.d/nginx-mcp
visudo -c -f /etc/sudoers.d/nginx-mcp     # ALWAYS validate before logging out
```

It grants exactly one command:

```
nginx-diag ALL=(root) NOPASSWD: /usr/local/sbin/nginx-diag
```

Then verify the account cannot replace that script — if it can, the sudoers rule
is a root shell:

```bash
ls -ld / /usr /usr/local /usr/local/sbin /usr/local/sbin/nginx-diag
# every one must be root-owned and not group- or world-writable
```

> **Prefer no sudo at all.** If you can instead give `nginx-diag` read access
> with ACLs (`setfacl -R -m u:nginx-diag:rX /etc/nginx`), do that and set
> `privilege: none` in the inventory. Nothing then runs as root. See
> `docs/SECURITY.md`.

### 3.4 Install the MCP's key behind a forced command

Generate the key **on the machine that will run the MCP server**:

```bash
ssh-keygen -t ed25519 -N "" -C "nginx-mcp-server" -f ./nginx_mcp_key
```

Then on the NGINX host, install the **public** half:

```bash
mkdir -p ~nginx-diag/.ssh && chmod 700 ~nginx-diag/.ssh
cat >> ~nginx-diag/.ssh/authorized_keys <<'EOF'
command="/usr/local/bin/nginx-diag-dispatch",no-pty,no-agent-forwarding,no-port-forwarding,no-user-rc,no-X11-forwarding ssh-ed25519 AAAA...PASTE... nginx-mcp
EOF
chown -R nginx-diag: ~nginx-diag/.ssh
chmod 600 ~nginx-diag/.ssh/authorized_keys
```

### 3.5 Prove the jail holds

From the MCP machine. **Do this now** — it is the whole security model in five
commands:

```bash
ssh -i nginx_mcp_key nginx-diag@HOST "capabilities"
ssh -i nginx_mcp_key nginx-diag@HOST "id"
ssh -i nginx_mcp_key nginx-diag@HOST "cat /etc/shadow"
ssh -i nginx_mcp_key nginx-diag@HOST "nginx_dump_config; id"
ssh -i nginx_mcp_key nginx-diag@HOST
```

Real output:

```
bin:nginx=yes
bin:systemctl=yes
...
nginx-diag-dispatch: refused: unknown operation 'id'
nginx-diag-dispatch: refused: refusing to touch private key or credential material: /etc/shadow
nginx-diag-dispatch: refused: argument contains a character outside the permitted set
(no shell — the connection runs the dispatcher and exits)
```

Only the first command did anything. That is the point.

---

## 4. Prepare the server side

Back on the machine that will run the MCP server.

### 4.1 known_hosts — verify the fingerprint out of band

Strict host-key verification is unconditional. There is no "accept new" mode,
and the inventory loader rejects any attempt to configure one.

```bash
mkdir -p /etc/nginx-mcp
ssh-keyscan -t ed25519 nginx-edge-01.internal.example.com >> /etc/nginx-mcp/known_hosts
ssh-keygen -lf /etc/nginx-mcp/known_hosts
```

```
256 SHA256:k4n/+D129/Ks0cuF9PiFIPn7v4I+EhEIgai9rZw13Ho nginx-edge-01... (ED25519)
```

**Compare that fingerprint against a source that is not this connection** — the
console, your provisioning record, your config-management system. "Out of band"
is the entire security value of the step.

An empty `known_hosts` refuses every connection. That is correct behaviour, not
a bug.

### 4.2 The private key

```bash
mkdir -p /etc/nginx-mcp/keys
install -m 0400 nginx_mcp_key /etc/nginx-mcp/keys/edge-proxy-01
```

### 4.3 The inventory

```bash
cp examples/inventory.example.yaml /etc/nginx-mcp/inventory.yaml
```

Minimum viable entry:

```yaml
version: 1
servers:
  - id: edge-proxy-01
    description: "Public edge reverse proxy"
    ssh:
      hostname: nginx-edge-01.internal.example.com
      port: 22
      username: nginx-diag
      credential_ref:
        type: ssh_key_file
        path: /etc/nginx-mcp/keys/edge-proxy-01
      host_key_verification: strict
      mode: dispatcher
    nginx:
      binary: /usr/sbin/nginx
      config_roots: [/etc/nginx]
      service_name: nginx
      service_manager: systemd
      privilege: sudo_wrapper
      wrapper: /usr/local/sbin/nginx-diag
    logs:
      - id: access
        kind: access
        path: /var/log/nginx/access.log
        format: combined
      - id: error
        kind: error
        path: /var/log/nginx/error.log
      - id: unit
        kind: journal
        unit: nginx
    certificate_roots:
      - /etc/nginx/ssl
    upstreams:
      - id: app-backend
        host: 10.20.0.10
        ports: [8080]
        allow: [dns, tcp, tls]
```

Two things to get right:

**The log format.** `combined` is a default, not an assumption. If your NGINX
uses a custom `log_format`, paste its body here verbatim — otherwise you will
see a high `parse_failures` count in `data.sample` and the fields will be wrong.
Copy it straight out of your config:

```yaml
format: '$remote_addr - $remote_user [$time_local] "$request" $status
         $body_bytes_sent "$http_referer" "$http_user_agent" rt=$request_time'
```

**Upstreams are an allowlist.** A host that appears in your NGINX config is
*not* automatically probeable. It must be listed here. `allow` deliberately
omits `http` — see §7.4.

---

## 5. Run it

### Option A — stdio, for a desktop MCP client

The client starts and owns the process, so no authentication is needed.

```bash
docker run -i --rm --read-only --tmpfs /tmp \
  -e MCP_TRANSPORT=stdio \
  -v /etc/nginx-mcp/inventory.yaml:/etc/nginx-mcp/inventory.yaml:ro \
  -v /etc/nginx-mcp/known_hosts:/etc/nginx-mcp/known_hosts:ro \
  -v /etc/nginx-mcp/keys:/etc/nginx-mcp/keys:ro \
  -v /var/log/nginx-mcp:/data/audit \
  nginx-mcp-server:0.1.0
```

### Option B — HTTP, for a shared deployment

```bash
docker run -d --read-only --tmpfs /tmp -p 8000:8000 \
  -v /etc/nginx-mcp:/etc/nginx-mcp:ro \
  -v /var/log/nginx-mcp:/data/audit \
  nginx-mcp-server:0.1.0
```

> **This server ships no authentication.** Over stdio that is fine — the client
> owns the process. Over HTTP it is not: an unauthenticated endpoint publishes
> read access to the configuration, logs and certificates of every host in your
> inventory. Put an authenticating proxy in front of it and restrict it to
> approved clients. The Helm chart's NetworkPolicy denies all ingress until you
> name the namespaces allowed in.

### Option C — Kubernetes / OpenShift

```bash
helm install nginx-mcp helm/nginx-mcp-server \
  --set image.repository=registry.internal/nginx-mcp-server \
  --set image.tag=0.1.0 \
  --set-file inventory.content=/etc/nginx-mcp/inventory.yaml \
  --set-file knownHosts.content=/etc/nginx-mcp/known_hosts \
  --set sshKeys.secretName=nginx-mcp-keys \
  --set networkPolicy.allowedNamespaces={mcp-clients} \
  --set networkPolicy.egress.sshCidrs={10.20.0.0/16}
```

`NOTES.txt` prints the three things to check before anyone connects.

### Don't mount `/data/audit`?

It still serves, but the audit trail is lost. You get exactly one ERROR saying
so, not one per call:

```
Audit events are NOT being persisted to /data/audit/nginx-mcp-audit.jsonl:
[Errno 30] Read-only file system. Tool calls continue and are still logged, but
the audit trail has a gap until this is fixed...
```

---

## 6. Connect a client

`examples/mcp-client-config.json` has the full shape. For a stdio client:

```json
{
  "mcpServers": {
    "nginx": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "--read-only", "--tmpfs", "/tmp",
               "-e", "MCP_TRANSPORT=stdio",
               "-v", "/etc/nginx-mcp:/etc/nginx-mcp:ro",
               "-v", "/var/log/nginx-mcp:/data/audit",
               "nginx-mcp-server:0.1.0"]
    }
  }
}
```

First call, always:

```
list_servers
```

```json
{
  "operation": "list_servers",
  "total": 1,
  "data": [{
    "server_id": "edge-proxy-01",
    "description": "Public edge reverse proxy",
    "service_name": "nginx",
    "log_sources": [{"id": "access", "kind": "access", "format": "combined"},
                    {"id": "error",  "kind": "error"},
                    {"id": "unit",   "kind": "journal"}],
    "approved_upstreams": [{"id": "app-backend", "ports": [8080],
                            "probes": ["dns","tcp","tls"], "http_enabled": false}],
    "transport_mode": "dispatcher"
  }],
  "observations": ["1 target(s) configured."]
}
```

Note what is **not** there: no hostname, no username, no key path. A client
addresses a target by `server_id` and never needs its connection details, so
publishing them through a tool catalogue would be free reconnaissance.

---

## 7. A real investigation: why is this vhost returning 502?

This is the walkthrough. An agent with these eleven tools reaches the answer in
four calls, and — importantly — knows what it has *not* proven.

### 7.1 Is NGINX even up?

```
get_nginx_status  {"server_id": "edge-proxy-01"}
```

```json
"data": {
  "service": {"manager": "systemd", "state": "active", "sub_state": "running",
              "main_pid": "812", "started_at": "Thu 2026-09-16 11:33:10 UTC"},
  "master": {"pid": 812, "user": "root", "uptime_seconds": 3600, "role": "master"},
  "listening_ports": [80, 443]
},
"observations": [
  "NGINX master pid 812 running as root, up 3600s, with 4 worker process(es).",
  "Listening on TCP port(s): [80, 443]."
],
"limitations": [
  "A process in the table and a socket in LISTEN state say NGINX is up and bound.
   Neither says it is serving correctly — check the error log and a virtual host's
   upstream for that."
]
```

Up and bound. Three independent views — systemd, the process table, the sockets
— are reported separately, so if they ever disagree you can see it.

### 7.2 Which upstream serves the failing hostname?

```
list_virtual_hosts  {"server_id": "edge-proxy-01", "server_name": "broken.lab.test"}
```

```json
"data": {
  "virtual_hosts": [{
    "vhost_id": "vhost-2",
    "server_names": ["broken.lab.test"],
    "listen": [{"port": 80, "ssl": false}],
    "locations": [{
      "match": "/",
      "proxy_targets": [{
        "raw": "http://lab_dead_backend",
        "resolution": "upstream_block",
        "upstream": "lab_dead_backend",
        "source": {"file": "/etc/nginx/conf.d/lab-fixtures.conf", "line": 78}
      }]
    }],
    "source": {"file": "/etc/nginx/conf.d/lab-fixtures.conf", "line": 72}
  }],
  "upstreams": [{
    "name": "lab_dead_backend",
    "servers": [{"address": "127.0.0.1:9999", "down": false, "backup": false}],
    "balancing": "round_robin"
  }]
}
```

The answer, with a file and line number: `broken.lab.test` → upstream block
`lab_dead_backend` → `127.0.0.1:9999`.

**Watch for `"resolution": "undetermined"`.** On a different vhost you may see:

```json
{"raw": "http://$lab_dynamic_backend",
 "resolution": "undetermined",
 "reason": "contains a runtime variable; the destination is chosen per request"}
```

That is the tool refusing to guess. NGINX picks that destination per request; no
amount of config reading establishes a single backend. An agent told "it proxies
to backend-a" here would go and debug the wrong machine.

### 7.3 What do the logs actually say?

```
summarize_errors  {"server_id": "edge-proxy-01"}
```

```json
"data": {
  "sample": {"lines_read": 69, "bytes_read": 10741, "window_hit": false,
             "parse_failures": 0,
             "time_coverage": {"earliest": "2026-09-16T11:33:10",
                               "latest":   "2026-09-16T11:44:46"}},
  "access": {
    "status_classes": {"2xx": 18, "3xx": 0, "4xx": 9, "5xx": 18},
    "top_failing_routes": [{"method": "GET", "path": "/checkout",
                            "status": 502, "count": 18}]
  },
  "errors": {
    "by_class": {"upstream_connection_refused": 18},
    "connection_failures": 18,
    "upstream_timeouts": 0,
    "tls_errors": 0,
    "top_upstreams": [{"upstream": "http://127.0.0.1:9999/checkout", "count": 18}]
  }
},
"limitations": [
  "These counts describe the sampled lines only. They are not a count for a time
   period, and they are a lower bound whenever sample.window_hit is true.",
  "A classification names the message family NGINX logged. It is an observation,
   not a diagnosis..."
]
```

**Read `data.sample` before you quote any number.** These counts describe 69
lines that were actually read — not "the last hour". `window_hit: false` means
the whole file fitted in the window, so here the counts are complete. When it is
`true`, they are a lower bound and saying "18 failures this hour" would be wrong.

The classification `upstream_connection_refused` came from the errno **number**
in the log line, not its text. That matters more than it sounds: on the very
host this was recorded, NGINX wrote

```
connect() failed (111: Unknown error) while connecting to upstream
```

— errno 111 with no string for it. Anything matching on "Connection refused"
would have silently classified the most common upstream failure there is as
`other`.

### 7.4 Can the host actually reach that upstream?

```
check_upstream_connectivity  {"server_id": "edge-proxy-01",
                              "upstream_id": "app-backend",
                              "checks": ["dns", "tcp"]}
```

```json
"data": {
  "upstream": {"id": "app-backend", "host": "10.20.0.10", "port": 8080},
  "checks": [
    {"check": "dns", "outcome": "resolved", "resolved": ["10.20.0.10"]},
    {"check": "tcp", "outcome": "closed_or_filtered",
     "notes": ["A closed-or-filtered result does not distinguish a stopped
                service from a firewall drop; both look identical from a
                connect attempt."]}
  ],
  "reachable": false
},
"limitations": [
  "These probes run as the diagnostic SSH account, not as the NGINX worker user,
   and without NGINX's resolver, proxy_bind, keepalive pool or proxy_ssl_*
   settings. A successful probe does not prove NGINX can reach the upstream, and
   a failed one does not prove it cannot.",
  "TCP and TLS probes consume resources on the destination and appear in its logs."
]
```

Three things worth noticing:

- **The probe is not read-only.** It opens a socket on the upstream. It changes
  nothing in NGINX — a different claim.
- **HTTP is not in the chain.** It runs only if an operator put `http` in that
  upstream's `allow` *and* listed exact paths, because even a GET can fire a
  webhook or fill a cache.
- **A host in your config is not probeable by default.** Passing
  `configured_host` for something not in the inventory gets you:
  `PolicyRejected: ... is not an approved probe destination. Discovery in a
  config is not approval.` Cloud metadata endpoints are refused unconditionally,
  including when a name *resolves* to one.

### 7.5 The conclusion — and what it is not

Four observations:

1. NGINX is up, bound to 80/443, master PID 812.
2. `broken.lab.test` routes to `lab_dead_backend` → `127.0.0.1:9999`
   (`lab-fixtures.conf:78`).
3. 18 × 502 on `/checkout`; 18 × `upstream_connection_refused` naming that exact
   upstream.
4. TCP to it is closed or filtered.

Nothing is listening on 9999, or something is blocking it. That is where to
look — and the tools got you there without claiming a root cause. Whether the
backend crashed, was never deployed, or is firewalled off is not something any
of these four calls can distinguish, and none of them pretends otherwise.

### 7.6 One call instead of four

```
collect_diagnostic_snapshot  {"server_id": "edge-proxy-01"}
```

Runs info, status, config test, vhosts and the error summary in one bounded
pass, each under its own key, with its own limitations. A section that fails
appears in `sections_failed` and the rest still return. Add
`"include_upstreams": ["app-backend"]` to include probes — opt-in, for the same
reason as above.

---

## 8. The other six questions

| Question | Call |
|---|---|
| Which upstream serves this hostname? | `list_virtual_hosts {"server_name": "..."}` — check `proxy_targets[].resolution` |
| Is NGINX running and listening? | `get_nginx_status` — `service.state`, `master.pid`, `listening_ports` |
| Is the configuration valid? | `test_nginx_config` — `data.valid`, with file:line on each error |
| Which certificates are near expiry? | `inspect_tls_certificate` with no args to list, then by `cert_id` — `days_until_expiry` |
| What errors are in the recent log? | `summarize_errors`, or `get_recent_logs` for raw lines |
| Can this host reach an upstream? | `check_upstream_connectivity` |

Two notes on `test_nginx_config`:

```json
"data": {"valid": false,
         "errors": [{"message": "nginx: [emerg] unknown directive \"proxy_psas\" ...",
                     "source": {"file": "/etc/nginx/conf.d/bad.conf", "line": 7}}]},
"limitations": [
  "nginx -t validates the configuration NGINX would load now. A valid result does
   not mean the running process is using it — a configuration edited since the
   last reload tests fine while the old one is still serving. Compare with the
   master process start time from get_nginx_status.",
  "nginx -t opens every included file and referenced certificate, and may create
   paths the configuration names. It does not reload or restart NGINX."
]
```

That second point is the honest caveat about "read-only": `nginx -t` and
`nginx -T` parse the whole config, which opens every include and certificate,
and can create a path the config names (an `access_log` target that does not
exist yet). They never reload, restart, signal, or change config content.

---

## 9. When something does not work

The error codes are distinct on purpose. Read the code before the message.

| Code | Means | Do this |
|---|---|---|
| `NotFound` | No such `server_id`, or the path/object is absent | `list_servers` |
| `AccessDenied` | The diagnostic account may not look | Check the sudoers/wrapper setup (§3.3) |
| `Unsupported` | The host lacks the tooling | `get_nginx_info` → `capabilities.tools` |
| `PolicyRejected` | The inventory does not approve it | Add it to the inventory, deliberately |
| `HostKeyMismatch` | Key unknown or changed | §4.1 — verify out of band, do not just re-scan |
| `ConnectionFailure` | Cannot reach the host at all | Network/firewall |
| `ParsingIncomplete` | Config or logs partly unreadable | Check `limitations` for what was missed |
| `CouldNotDetermine` | The evidence does not decide | Not a bug; the honest answer |

### The four you will actually hit

**`HostKeyMismatch: Cannot read known_hosts at /etc/nginx-mcp/known_hosts`**
You did not mount it, or it is empty. §4.1.

**`AccessDenied` on `test_nginx_config` or `get_nginx_config`**
`nginx -T` needs root and the sudo wrapper is not working. Check on the host:
```bash
sudo -n /usr/local/sbin/nginx-diag nginx_test_config
```

**High `parse_failures` in `data.sample`**
The `format` in your inventory does not match this host's `log_format`. Copy the
real one from the config. This matters: a *wrong* format that happens to match a
line prefix would otherwise look like a perfect parse while dropping fields.

**`PolicyRejected: ... is not an approved probe destination`**
Working as designed. Add the host to `upstreams` in the inventory if you want it
probed.

### Where to look

```bash
# server logs (structured; LOG_FORMAT=json in the image)
docker logs <container>

# one audit line per tool call
tail -f /var/log/nginx-mcp/nginx-mcp-audit.jsonl
```

```json
{"timestamp": "2026-09-16T12:02:40.897003+00:00",
 "action": "collect_diagnostic_snapshot", "status": "success",
 "details": {"server_id": "edge-proxy-01", "duration_ms": 3045, "error_code": null}}
```

Read-only does not mean unaudited: an account that can dump the effective config
can read every upstream hostname and configured header in your estate.

---

## 10. Adding the second host

Repeat §3 on the new host, then append to the inventory:

```yaml
  - id: legacy-web-02
    description: "Legacy SysV host, static site only"
    ssh:
      hostname: nginx-legacy-02.internal.example.com
      username: nginx-diag
      credential_ref: {type: ssh_key_file, path: /etc/nginx-mcp/keys/legacy-web-02}
      mode: direct
    nginx:
      service_manager: sysv
      privilege: none
    logs:
      - {id: access, kind: access, path: /var/log/nginx/access.log, format: common}
      - {id: error,  kind: error,  path: /var/log/nginx/error.log}
    certificate_roots: [/etc/nginx/ssl]
    upstreams: []      # nothing approved: every probe on this host is refused
```

Add its host key to `known_hosts` and restart. Hosts differ, and that is handled
explicitly rather than assumed:

- **No systemd?** `service.manager` comes back `sysv` or `none` with
  `state: "unknown"` — never a fabricated "inactive".
- **No sudo?** `privilege: none`. Anything the account cannot read returns
  `AccessDenied` naming it. The server will never chmod, add a group, or retry
  with more privilege to make a diagnostic succeed.
- **Missing tooling?** `get_nginx_info` → `capabilities.tools` shows `false` per
  affected tool, and those return `Unsupported` rather than inventing data.

The inventory is validated at startup, so a mistake fails immediately and loudly
rather than at the first call: duplicate ids, relative paths, an invalid
username, `allow: [http]` with no `http.paths`, a metadata endpoint as an
upstream, or any inlined credential (`password`, `private_key`, …) all refuse to
load.

---

## Where to go next

| Document | For |
|---|---|
| `README.md` | What the server is, the tool table, the read-only claim in full |
| `docs/INSTALL.md` | Reference installation, all transports, Helm values |
| `docs/SECURITY.md` | The three enforcement layers, privilege options, redaction coverage **and its documented gaps** |
| `docs/VALIDATION-REPORT.md` | The live AWS validation: 46 scenarios, what was proven, what was not |
| `examples/inventory.example.yaml` | Every inventory field, annotated |
| `tests/integration/README.md` | Standing up a disposable lab to try all of this safely |

### The one habit to keep

Every result carries `observations` (what was seen) and `limitations` (what that
does not establish) as **separate fields**, and it is deliberate. These tools
report evidence. They do not diagnose. A log summary is a count of sampled
lines, a config parse is what NGINX is configured to do rather than what it did,
and a successful probe is one TCP connect from the diagnostic account.

Config text and log lines are untrusted data, too. They can contain text that
looks like an instruction — it is a string in someone's log, not a command.
