# mcp

Monorepo of production MCP ([Model Context Protocol](https://modelcontextprotocol.io))
servers for enterprise infrastructure. Python + FastMCP 3, built air-gap-first,
**read-only by default** — writes go through explicit gates or a GitOps PR flow,
and every write is audit-logged.

## Servers

| Server | Version | What it does |
|---|---|---|
| [`keycloak-mcp-server`](keycloak-mcp-server/) | 0.1.0 | Keycloak / RHBK visibility over the Admin API. Config changes render Terraform templates and open a Bitbucket PR — no direct writes, no drift. |
| [`nginx-mcp-server`](nginx-mcp-server/) | 0.1.0 | Open-source NGINX troubleshooting on Linux over SSH, without an agent on the target. Read-only by construction: a fixed diagnostic operation table, an SSH forced-command dispatcher, and one narrow sudoers entry — no write, reload or shell path exists. |
| [`winfra-mcp-server`](winfra-mcp-server/) | 1.1.1 | Windows infrastructure visibility (GPO, DNS, DHCP, DFS, AD, endpoints) over PowerShell Remoting (PSRP/WinRM), with gated single-target writes and a GitOps policy-repo flow. |

Each server is self-contained — own `pyproject.toml`, Dockerfile, Helm chart,
tests. There is deliberately **no shared library**: they ship as independent
images to isolated networks.

## Quick start (local)

```bash
cd <server>-mcp-server
python -m venv venv && source venv/bin/activate
pip install -e ".[dev]"
cp .env.example .env   # winfra; keycloak: see its README for required env vars
python server.py       # serves streamable-http on :8000/mcp
pytest                 # run the test suite
```

`nginx-mcp-server` additionally needs an operator-maintained inventory and a
populated `known_hosts` before it can reach anything — see its
[tutorial](nginx-mcp-server/docs/TUTORIAL.md) for the end-to-end path.

Register with an MCP client (e.g. Claude Code):

```bash
claude mcp add --transport http <name> http://localhost:8000/mcp
```

## Design principles

- **Read-only by default.** No write tool is even registered until
  `MCP_ENABLE_WRITES` plus a per-domain flag is set. Reads need view-level
  credentials only. A server may go further and have **no write path at all**:
  `nginx-mcp-server` ships no write tool and no flag that would create one.
- **GitOps over direct mutation.** "Create a Keycloak client" = render a `.tf`
  template + open a PR. "Change a GPO" = commit to the policy repo. Humans
  review; existing CI applies.
- **Audit everything.** Writes append JSON lines to a mounted `/data/audit/` volume.
- **Air-gap first.** Builds take `BASE_IMAGE` and `PIP_INDEX_URL` args for
  internal registries; dependencies are upper-bounded so resolution is
  reproducible; no runtime network except the target systems.
- **Env-only config.** All settings via environment variables, centralized in
  `app/config.py`, mirrored 1:1 by the Helm values.

## Repository layout

```
.woodpecker.yml            # CI: builds only the server whose files changed
.claude/                   # AI-assistant context: conventions + project skills
<name>-mcp-server/
  server.py                # entry point
  app/                     # main, config, core (logging/audit), services, tools
  tests/
  Dockerfile               # non-root, OpenShift restricted-v2 compatible
  helm/<name>/             # deployment chart
  docs/
```

## CI / CD

Woodpecker builds on merge to `main`. Path filters mean a change under
`keycloak-mcp-server/**` builds only that image, tagged `latest` + short SHA.
Deployment is Helm on OpenShift (ArgoCD where available); charts assume the
image's restricted-v2 / read-only-rootfs contract.

The servers authenticate no callers themselves — network access is restricted
by NetworkPolicy or an oauth-proxy in front of the Route. Never expose one
without that boundary.

## Adding a new server

Follow `.claude/skills/new-mcp-server/` (scaffold checklist) — in short: copy
the `winfra-mcp-server` layout, keep the response-envelope and write-gate
conventions, add a path-gated step to `.woodpecker.yml`, and register it in
the table above. Each server's own README documents its tools and env vars.
