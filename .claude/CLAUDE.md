# MCP Monorepo

Monorepo of Python MCP servers. Each top-level directory is one self-contained
server; there is no shared code between them (deliberate — they ship as
independent images to air-gapped environments).

| Server | Purpose |
|---|---|
| `keycloak-mcp-server` | Read-only Keycloak/RHBK Admin API + Terraform-PR write path |
| `nginx-mcp-server` | Read-only open-source NGINX troubleshooting over SSH (fixed diagnostic op table + forced-command dispatcher; no write path at all) |
| `winfra-mcp-server` | Read-only Windows infra visibility (GPO/DNS/DHCP/DFS/AD) over PSRP/WinRM + gated GitOps writes |

## How an MCP server works here

- **Stack:** Python 3.10+, [FastMCP](https://gofastmcp.com) 3.x, `pyproject.toml` with hatchling.
- **Entry:** `app/main.py:run()` exposed as a console script (`[project.scripts]`); root `server.py` is a thin `if __name__ == "__main__"` wrapper.
- **Transport:** streamable-http by default, env-driven (`MCP_TRANSPORT`, `MCP_HTTP_HOST/PORT/PATH`). Never hardcode host/port — FastMCP 3 takes them as `run()` kwargs.
- **Config:** all runtime config via env vars, centralized in `app/config.py`.
- **Layout:**
  ```
  <name>-mcp-server/
    server.py            # thin entry wrapper
    pyproject.toml       # deps with UPPER BOUNDS (air-gap reproducibility)
    app/
      main.py            # FastMCP init + register_all_tools()
      config.py          # env-driven config
      core/              # logging (logsetup.py), audit (audit.py), formatters
      tools/             # one module per tool domain; register_all_tools() in __init__.py
      services/          # backend clients / business logic
    tests/
    Dockerfile           # non-root UID 1001, group 0, OpenShift restricted-v2 compatible
    helm/<name>/         # chart matching the Dockerfile's assumptions
    docs/
  ```
- **Security posture:** read-only by default. Writes go through a gate (explicit
  env enable) or a GitOps path (commit .tf / policy files + open a PR) — never
  direct mutation without one of those. Every write is audit-logged to
  `/data/audit/*.jsonl` (JSON lines).
- **Responses:** tools return one consistent envelope
  (`data/total/truncated/errors/target_server/collected_at`) documented ONCE in
  server instructions, not per-tool `outputSchema` (measured: per-tool schema
  doubled catalogue tokens).
- **Logging:** structured, `LOG_FORMAT=json|text`, `LOG_LEVEL` env vars, via `app/core/logsetup.py`.

## Adding a new MCP server

1. Copy the layout of `winfra-mcp-server` (it's the reference implementation).
   Use the **mcp-builder** skill for tool-design guidance (naming, descriptions,
   pagination, error surfaces).
2. `pyproject.toml`: pin dependency upper bounds; declare the console script;
   add a `dev` extra with pytest/ruff.
3. Dockerfile conventions (see the two existing ones):
   - `python:3.12-slim` base, `ARG BASE_IMAGE` + `ARG PIP_INDEX_URL` for
     internal-registry builds
   - multi-stage if anything needs a C toolchain (see winfra's krb5 build)
   - non-root `useradd -r -u 1001 -g 0`, `chgrp 0 && chmod g=u` on writable
     dirs, root filesystem read-only-safe (writes only under mounted `/data` and `/tmp`)
   - `EXPOSE 8000`, env-driven config, healthcheck or tcp probe on 8000
4. Helm chart under `helm/<name>/`, matching the image's SCC assumptions.
5. Tests under `tests/`, run with `pytest`.
6. CI: add a build step to root `.woodpecker.yml` gated on
   `when: path: "<name>-mcp-server/**"` — merges to `main` build only the
   changed server.

## Relevant skills

- **new-mcp-server** (project) — scaffold/review a server against the house standard.
- **mcp-devops** (project) — Docker/Woodpecker/Helm/OpenShift build & deploy conventions.
- **keycloak-tf-adapt** (project) — adapt the keycloak Terraform PR write path to a new network.
- **mcp-builder** — designing/building MCP servers and their tools (FastMCP patterns).
- **winfra-mcp-server** — deploying/hardening/using the winfra server specifically.
- **keycloak-admin** — Keycloak/RHBK Admin API domain knowledge for the keycloak server.

## Conventions

- Hebrew or English in discussion; code, comments, and docs in English.
- Air-gap first: every build must work with an internal PyPI mirror and base
  image (`PIP_INDEX_URL` / `BASE_IMAGE` build args). No network at runtime
  except the server's own target systems.
- Don't create shared libraries across servers without explicit decision —
  duplication is accepted for shipping independence.
