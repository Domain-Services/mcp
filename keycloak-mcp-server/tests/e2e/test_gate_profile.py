"""The shipped Helm profiles behave as documented, against a live server.

values-writes-runtime.yaml claims to open only `session` and `user`. That claim
is what stops an "incident response" deployment from quietly also permitting
realm and client writes, so it is worth checking against the real registration
path rather than trusting the YAML.
"""

import asyncio
import json
import os
import sys
from pathlib import Path

HERE = Path(os.environ.get("E2E_WORK", Path(__file__).parent / ".work"))
REPO = Path(__file__).resolve().parents[2]

# Exactly what values-writes-runtime.yaml sets.
os.environ.update({
    "KEYCLOAK_URL": os.environ.get("E2E_KEYCLOAK_URL", "https://localhost:18443"),
    "KEYCLOAK_REALM": "master",
    "KEYCLOAK_CLIENT_ID": "mcp-writer",
    "KEYCLOAK_CLIENT_SECRET": "e2e-writer-secret",
    "KEYCLOAK_CA_BUNDLE": str(HERE / "kc/certs/tls.crt"),
    "LOG_LEVEL": "WARNING",
    "MCP_ENABLE_WRITES": "true",
    "MCP_ENABLE_WRITES_SESSION": "true",
    "MCP_ENABLE_WRITES_USER": "true",
})
sys.path.insert(0, str(REPO))

from fastmcp import Client  # noqa: E402

import app.main as m  # noqa: E402

PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"{'PASS' if cond else 'FAIL'}  {name}"
          + (f"\n        -> {str(detail)[:400]}" if detail and not cond else ""))


async def main():
    async with Client(m.mcp) as c:
        tools = {t.name for t in await c.list_tools()}
        r = await c.call_tool("list_write_capabilities", {})
        caps = (r.structured_content or json.loads(r.content[0].text))["data"]

        print("\n--- runtime profile: only session + user " + "-" * 22)
        on = {ns for ns, v in caps["namespaces"].items() if v["enabled"]}
        check("exactly session and user are enabled", on == {"session", "user"}, on)

        check("session tools are registered",
              {"logout_user_sessions", "clear_user_brute_force",
               "logout_all_realm_sessions"} <= tools,
              sorted(t for t in tools if "logout" in t or "brute" in t))
        check("user tools are registered",
              {"create_user", "reset_user_password", "set_user_enabled"} <= tools,
              sorted(t for t in tools if "user" in t))

        # The point of the profile: configuration writes stay unavailable.
        closed = {"create_realm", "delete_realm", "export_realm", "import_realm",
                  "create_client", "delete_client", "regenerate_client_secret",
                  "create_realm_role", "delete_realm_role", "create_group",
                  "delete_group", "create_identity_provider",
                  "create_authentication_flow", "create_authz_resource"}
        leaked = closed & tools
        check("no configuration write tool is exposed", not leaked, sorted(leaked))

        check("closed namespaces still report what they would expose",
              all(caps["namespaces"][ns]["tools"]
                  for ns in ("realm", "client", "role", "idp", "auth", "authz", "group")),
              {ns: len(v["tools"]) for ns, v in caps["namespaces"].items()})

        print("\n--- reads that need a privileged account " + "-" * 22)
        # Claimed earlier as "work under an open gate" — verify rather than assert.
        res = await c.call_tool("resolve_client_uuid",
                                {"realm": "corp", "client_id": "payments-api"})
        uuid = (res.structured_content or json.loads(res.content[0].text))["data"]["client_uuid"]

        res = await c.call_tool("keycloak_read",
                                {"operation": "list_organizations", "params": {"realm": "corp"}})
        out = res.structured_content or json.loads(res.content[0].text)
        check("list_organizations succeeds with a manage-capable account", out["success"], out)

        res = await c.call_tool("keycloak_read",
                                {"operation": "test_client_nodes_available",
                                 "params": {"realm": "corp", "client_uuid": uuid}})
        out = res.structured_content or json.loads(res.content[0].text)
        # No cluster nodes are registered, so the call may legitimately fail —
        # what matters is that it is no longer a *permission* failure.
        check("test_client_nodes_available is no longer forbidden",
              out["success"] or "Forbidden" not in out.get("error", ""), out)

    print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
    if FAIL:
        print("FAILED:\n  " + "\n  ".join(FAIL))
    return 1 if FAIL else 0


sys.exit(asyncio.run(main()))
