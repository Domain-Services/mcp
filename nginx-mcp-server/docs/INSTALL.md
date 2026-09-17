# Installation

Two halves: the **target** (each NGINX host gets a diagnostic account) and the
**server** (runs wherever your MCP client can reach it). Do the target first —
the server is useless without one, and the inventory needs facts from it.

## 1. Target setup

Per NGINX host. Nothing here is a persistent agent or daemon: two shell scripts
and an SSH account.

```bash
# --- the account -------------------------------------------------------
useradd -r -s /bin/sh -m nginx-diag
passwd -l nginx-diag                 # key authentication only
usermod -aG adm nginx-diag           # /var/log/nginx is 0640 root:adm

# --- the dispatcher and the wrapper -------------------------------------
install -o root -g root -m 0755 deploy/dispatcher/nginx-diag-dispatch /usr/local/bin/
install -o root -g root -m 0755 deploy/dispatcher/nginx-diag          /usr/local/sbin/

# Edit the roots at the top of BOTH scripts to match this host:
#   CONFIG_ROOTS, LOG_ROOTS, CERT_ROOTS, NGINX_BIN, SERVICE_NAME

# --- privilege ----------------------------------------------------------
# Only if the account cannot already read what it needs — see docs/SECURITY.md,
# which explains how to avoid this entirely with ACLs.
install -o root -g root -m 0440 deploy/sudoers/nginx-mcp /etc/sudoers.d/nginx-mcp
visudo -c -f /etc/sudoers.d/nginx-mcp      # validate BEFORE logging out

# --- verify the wrapper cannot be replaced ------------------------------
ls -ld / /usr /usr/local /usr/local/sbin /usr/local/sbin/nginx-diag
# every one must be root-owned and not group- or world-writable
```

Install the MCP's public key with a forced command and no forwarding:

```bash
mkdir -p ~nginx-diag/.ssh && chmod 700 ~nginx-diag/.ssh
cat >> ~nginx-diag/.ssh/authorized_keys <<'EOF'
command="/usr/local/bin/nginx-diag-dispatch",no-pty,no-agent-forwarding,no-port-forwarding,no-user-rc,no-X11-forwarding ssh-ed25519 AAAA...REPLACE... nginx-mcp
EOF
chown -R nginx-diag: ~nginx-diag/.ssh
chmod 600 ~nginx-diag/.ssh/authorized_keys
```

Check it holds:

```bash
ssh -i mcp_key nginx-diag@host capabilities     # prints bin:/os:/init: lines
ssh -i mcp_key nginx-diag@host id               # must be refused
ssh -i mcp_key nginx-diag@host                  # must not give a shell
```

Ansible equivalent for a fleet: `lab/ansible/site.yml` does all of the above
(it targets the disposable lab, but the account/dispatcher/sudoers tasks are the
same ones you want).

## 2. Server installation

```bash
cd nginx-mcp-server
pip install .                      # or: pip install -e ".[dev]" to run the tests
```

Air-gapped build of the container image:

```bash
docker build -t registry.internal/nginx-mcp-server:0.1.0 \
  --build-arg BASE_IMAGE=registry.internal/python:3.12-slim \
  --build-arg PIP_INDEX_URL=https://artifactory.internal/api/pypi/pypi/simple .
```

The image contains no credentials and no inventory; both are mounted.

## 3. known_hosts

Strict host-key verification is unconditional. Populate `known_hosts` before
anything will connect:

```bash
mkdir -p /etc/nginx-mcp
ssh-keyscan -t ed25519 nginx-edge-01.internal.example.com >> /etc/nginx-mcp/known_hosts
ssh-keygen -lf /etc/nginx-mcp/known_hosts     # compare with the host's own fingerprint
```

Verify the fingerprint out of band — over the console, a configuration
management system, or the provisioning record. Not over the connection you are
trying to authenticate.

An empty `known_hosts` means every connection is refused. That is the correct
failure mode, not a bug.

## 4. Inventory

```bash
cp examples/inventory.example.yaml /etc/nginx-mcp/inventory.yaml
chmod 640 /etc/nginx-mcp/inventory.yaml
```

Fill in, per host: hostname, username, the credential *reference*, the nginx
paths, the approved log sources with their formats, the certificate roots, and
the approved upstreams.

The loader fails at startup — not at call time — on: a duplicate id, a relative
or traversing path, `host_key_verification` other than `strict`, an invalid
username, `allow: [http]` without an explicit `http.paths` list, a metadata
endpoint as an upstream, or any inlined credential (`password`, `passphrase`,
`private_key`, `key_data`).

Getting the **log format** right matters: it defaults to `combined`, and a wrong
format shows up as a high `parse_failures` count in `data.sample`. Copy the
`log_format` body from the host's own config if it uses a custom one.

## 5. Keys

The private key is referenced by the inventory and never placed in it.

```bash
install -o nginxmcp -g nginxmcp -m 0400 id_ed25519 /etc/nginx-mcp/keys/edge-proxy-01
```

Kubernetes:

```bash
kubectl create secret generic nginx-mcp-keys \
  --from-file=edge-proxy-01=./id_ed25519 \
  --from-file=legacy-web-02=./id_ed25519_legacy
```

The chart mounts that Secret at `/etc/nginx-mcp/keys` with `defaultMode: 0400`.

## 6. Running

### stdio (default)

The client owns the process, so no authentication is needed. Configuration:
`examples/mcp-client-config.json`.

```bash
export NGINX_MCP_INVENTORY=/etc/nginx-mcp/inventory.yaml
export NGINX_MCP_KNOWN_HOSTS=/etc/nginx-mcp/known_hosts
nginx-mcp-server
```

### HTTP

```bash
MCP_TRANSPORT=streamable-http MCP_HTTP_PORT=8000 nginx-mcp-server
```

**This server ships no authentication of its own.** An HTTP deployment must sit
behind an authenticating proxy and be restricted to approved clients —
otherwise it publishes read access to the configuration, logs and certificates
of every host in the inventory. See `docs/SECURITY.md`.

### Helm / OpenShift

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

The pod runs non-root (UID 1001, group 0), with a read-only root filesystem;
only `/data/audit` and `/tmp` are writable. `NOTES.txt` prints the three things
to check before anyone connects.

## 7. Verify

```bash
# the server starts and loads the inventory
nginx-mcp-server 2>&1 | head -5

# from a client: list_servers, then one real call
#   list_servers                       -> your server_ids
#   get_nginx_info {"server_id": "..."} -> version + capability map
```

A `false` entry in `data.capabilities.tools` means that host lacks the tooling
for that diagnostic. Install the package yourself if you want it (`iproute2` for
`ss`, `openssl`, `systemd` for `journalctl`); the MCP will never install
anything or change a permission to make a diagnostic succeed.

## 8. Audit

```bash
tail -f /data/audit/nginx-mcp-audit.jsonl
```

One line per tool call. Set `LOG_FORMAT=json` for structured server logs
alongside it.

## Environment reference

See `env.example`. Every ceiling there is a hard cap; an inventory entry may
lower it, never raise it.
