---
name: new-mcp-server
description: Scaffold and build a new MCP server in this monorepo following the house standard (FastMCP 3, air-gap Dockerfile, Helm, Woodpecker CI). Use when asked to create/add a new MCP server, add tools to one, or review a server against the repo conventions.
---

# New MCP server — how it works & best practices

`winfra-mcp-server/` is the reference implementation. When in doubt, do what it does.
For generic MCP tool-design guidance (naming, descriptions, errors), also load the
global **mcp-builder** skill.

## How a server works here

1. `server.py` → `app/main.py:run()` (also a console script in `[project.scripts]`).
2. `run()` sets up logging (`app/core/logsetup.py`), builds `FastMCP(name, instructions=...)`,
   calls `app.tools.register_all_tools(mcp)`, then `mcp.run(transport=..., host=..., port=...)`
   — all from env (`MCP_TRANSPORT=streamable-http`, `MCP_HTTP_HOST/PORT/PATH`).
   FastMCP 3: host/port are `run()` kwargs, never constructor args.
3. Each `app/tools/*.py` is one domain; tools call `app/services/*` clients; all config
   lives in `app/config.py` reading env vars only.
4. Writes: disabled by default. Enable via explicit env gate, or route through GitOps
   (commit file + open PR). Every write appends a JSON line to
   `/data/audit/*.jsonl` via `app/core/audit.py`.

## Best practices (learned here, not generic)

- **One response envelope, documented once.** All read tools return
  `{data, total, truncated, errors[], target_server, collected_at}`. Document it in
  the server `instructions=`, NOT per-tool `outputSchema` — per-tool schema doubled
  catalogue tokens on winfra (16.8k → 32.3k).
- **Paginate everything** (`limit`/`offset`), set `truncated`, and make `total` the
  pre-pagination count. Empty list is an answer, not an error.
- **Typed error codes**, not raw tracebacks: `NotFound | AccessDenied | Timeout |
  Unsupported | RemotingFailure` in `errors[]`, per target server.
- **Pin upper bounds** on every dependency in `pyproject.toml` (air-gap builds must
  resolve identically forever). Add a `dev` extra (pytest, pytest-cov, ruff);
  put C-extension auth stacks in their own extra (see winfra's `kerberos`).
- **Tool count discipline:** fewer, richer tools with good descriptions beat many
  thin ones — the catalogue is sent every session.

## Scaffold checklist

```
<name>-mcp-server/
  server.py  pyproject.toml  README.md
  app/{main.py, config.py, core/, services/, tools/}
  tests/  Dockerfile  helm/<name>/  docs/
```

1. Copy layout from `winfra-mcp-server`, rename package + console script.
2. Dockerfile (copy the closest existing one):
   - `ARG BASE_IMAGE=python:3.12-slim` + `ARG PIP_INDEX_URL` (internal registry)
   - multi-stage only if a C toolchain is needed; verify the compiled stack imports
     in the builder (`python -c "import gssapi"`-style) so it fails at build, not runtime
   - `useradd -r -u 1001 -g 0`; `chgrp -R 0 && chmod -R g=u` on writable dirs;
     `USER 1001`; writes only under mounted `/data` and `/tmp`
     (OpenShift restricted-v2 + `readOnlyRootFilesystem`)
   - `EXPOSE 8000`, healthcheck or tcp probe on 8000
3. Helm chart under `helm/<name>/` matching those Dockerfile assumptions.
4. Tests: `pytest` under `tests/`; at minimum one test per tool domain that
   exercises the envelope shape and error mapping.
5. CI: add a step to root `.woodpecker.yml` — same buildx plugin, gated
   `when: path: "<name>-mcp-server/**"`.
6. Update the server table in `.claude/CLAUDE.md`.

## Don'ts

- No shared library between servers (independent shipping is deliberate).
- No network at runtime except the server's own target systems.
- No direct-mutation write tool without an env gate or GitOps path + audit log.
