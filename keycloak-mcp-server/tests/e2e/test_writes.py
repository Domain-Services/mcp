"""Write-gate e2e: CRUD against live Keycloak with every gate opened.

Run as its own process by run_e2e.sh, because the gates are read at import time
— test_e2e.py proves the default (closed) state, this proves the open one.

Uses a separate `mcp-writer` service account holding manage-* roles, so the
read-only posture of `mcp-readonly` that the main suite depends on is untouched.

Covers what the goal asks of writes: successful execution, negative tests for
invalid input and missing confirmation, permission failures, and cleanup
verification after destructive operations.
"""

import asyncio
import json
import os
import sys
from pathlib import Path

HERE = Path(os.environ.get("E2E_WORK", Path(__file__).parent / ".work"))
REPO = Path(__file__).resolve().parents[2]
KC_URL = os.environ.get("E2E_KEYCLOAK_URL", "https://localhost:18443")

# Gates must be set before app.main is imported: write tools self-register.
os.environ.update({
    "KEYCLOAK_URL": KC_URL,
    "KEYCLOAK_REALM": "master",
    "KEYCLOAK_CLIENT_ID": "mcp-writer",
    "KEYCLOAK_CLIENT_SECRET": "e2e-writer-secret",
    "KEYCLOAK_CA_BUNDLE": str(HERE / "kc/certs/tls.crt"),
    "KEYCLOAK_AUDIT_LOG_PATH": str(HERE / "audit-writes.jsonl"),
    "LOG_LEVEL": "WARNING",
    "MCP_ENABLE_WRITES": "true",
    **{f"MCP_ENABLE_WRITES_{ns.upper()}": "true" for ns in
       ("realm", "user", "group", "client", "role", "idp", "auth", "session", "authz")},
})
sys.path.insert(0, str(REPO))

from fastmcp import Client  # noqa: E402

import app.main as m  # noqa: E402

PASS, FAIL = [], []
REALM = "corp"


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"{'PASS' if cond else 'FAIL'}  {name}"
          + (f"\n        -> {str(detail)[:400]}" if detail and not cond else ""))


def section(title):
    print(f"\n--- {title} " + "-" * max(0, 60 - len(title)))


async def call(c, tool, **kw):
    res = await c.call_tool(tool, kw)
    return res.structured_content or json.loads(res.content[0].text)


async def read(c, operation, **params):
    return await call(c, "keycloak_read", operation=operation, params=params)


async def main():
    async with Client(m.mcp) as c:
        tools = {t.name for t in await c.list_tools()}

        section("gate is open")
        r = await call(c, "list_write_capabilities")
        caps = r["data"]
        check("every namespace reports enabled",
              all(v["enabled"] for v in caps["namespaces"].values()), caps["namespaces"])
        total = sum(len(v["tools"]) for v in caps["namespaces"].values())
        check("42 write tools catalogued", total == 42, total)
        check("write tools are registered when the gate is open",
              {"create_user", "delete_user", "logout_user_sessions"} <= tools,
              sorted(t for t in tools if "user" in t))

        section("write tools are annotated for what they are")
        listed = {t.name: t for t in await c.list_tools()}
        for name in ("delete_realm", "delete_user", "logout_all_realm_sessions",
                     "regenerate_client_secret"):
            a = listed[name].annotations
            check(f"{name} is destructive, not read-only",
                  a.readOnlyHint is False and a.destructiveHint is True, a)
        check("rotating a secret is NOT idempotent (a retry mints another)",
              listed["regenerate_client_secret"].annotations.idempotentHint is False,
              listed["regenerate_client_secret"].annotations)
        check("deleting IS idempotent (a retry finds it already gone)",
              listed["delete_user"].annotations.idempotentHint is True,
              listed["delete_user"].annotations)
        check("creating is not idempotent (a retry duplicates or 409s)",
              listed["create_user"].annotations.idempotentHint is False,
              listed["create_user"].annotations)
        check("writes are closed-world (one configured Keycloak)",
              all(listed[n].annotations.openWorldHint is False
                  for n in ("create_user", "delete_realm", "logout_user_sessions")))

        section("negative: nothing executes without confirm")
        r = await call(c, "create_user", realm=REALM, username="should-not-exist",
                       dry_run=False)
        check("execution refused without confirm=true",
              not r["success"] and "confirm=true" in r["error"], r)
        found = (await read(c, "list_users", realm=REALM, search="should-not-exist"))["data"]
        check("refused call created nothing", found == [], found)

        section("dry run plans without acting")
        r = await call(c, "create_user", realm=REALM, username="dryrun-user")
        check("dry run is the default",
              r["success"] and r["data"]["dry_run"] and r["data"]["method"] == "POST", r)
        check("dry run reports the exact path",
              r["data"]["path"] == f"/admin/realms/{REALM}/users", r["data"])
        found = (await read(c, "list_users", realm=REALM, search="dryrun-user"))["data"]
        check("dry run created nothing", found == [], found)

        section("create -> read -> update -> delete: user")
        r = await call(c, "create_user", realm=REALM, username="e2e-writer-user",
                       email="ew@example.com", first_name="E", last_name="W",
                       dry_run=False, confirm=True)
        check("create_user executes", r["success"] and not r["data"]["dry_run"], r)
        users = (await read(c, "list_users", realm=REALM, search="e2e-writer-user"))["data"]
        check("created user is readable", len(users) == 1, users)
        uid = users[0]["id"] if users else ""

        r = await call(c, "update_user", realm=REALM, user_id=uid,
                       attributes={"firstName": "Updated"}, dry_run=False, confirm=True)
        check("update_user executes", r["success"], r)
        u = (await read(c, "get_user", realm=REALM, user_id=uid))["data"]
        check("update is visible on read", u.get("firstName") == "Updated", u)

        r = await call(c, "set_user_enabled", realm=REALM, user_id=uid, enabled=False,
                       dry_run=False, confirm=True)
        check("set_user_enabled executes", r["success"], r)
        u = (await read(c, "get_user", realm=REALM, user_id=uid))["data"]
        check("user is disabled", u.get("enabled") is False, u)

        section("negative: destructive ops demand the target back")
        r = await call(c, "delete_user", realm=REALM, user_id=uid, dry_run=False,
                       confirm=True, confirm_target="wrong")
        check("delete refused when confirm_target mismatches",
              not r["success"] and "confirm_target" in r["error"], r)
        still = (await read(c, "get_user", realm=REALM, user_id=uid))["data"]
        check("user survived the refused delete", still.get("id") == uid, still)

        section("credential handling")
        r = await call(c, "reset_user_password", realm=REALM, user_id=uid,
                       password="Sup3rSecret!", temporary=True)
        check("password dry run masks the value",
              r["data"]["body"]["value"] == "***", r["data"])
        r = await call(c, "reset_user_password", realm=REALM, user_id=uid,
                       password="Sup3rSecret!", temporary=True, dry_run=False,
                       confirm=True, confirm_target=uid)
        check("reset_user_password executes", r["success"], r)
        check("password is not echoed back", "Sup3rSecret!" not in json.dumps(r), r)
        creds = await read(c, "list_user_credentials", realm=REALM, user_id=uid)
        check("credential listing stays secret-gated",
              not creds["success"] and "credential material" in creds["error"], creds)

        section("roles and groups")
        r = await call(c, "create_realm_role", realm=REALM, name="e2e-writer-role",
                       description="written by the e2e suite", dry_run=False, confirm=True)
        check("create_realm_role executes", r["success"], r)
        role = (await read(c, "get_realm_role", realm=REALM, role_name="e2e-writer-role"))["data"]
        check("created role is readable", role.get("name") == "e2e-writer-role", role)

        r = await call(c, "add_user_realm_roles", realm=REALM, user_id=uid,
                       roles=[{"id": role["id"], "name": role["name"]}],
                       dry_run=False, confirm=True)
        check("add_user_realm_roles executes", r["success"], r)
        mapped = (await read(c, "get_user_realm_role_mappings", realm=REALM, user_id=uid))["data"]
        check("role assignment is visible",
              any(x["name"] == "e2e-writer-role" for x in mapped), mapped)

        r = await call(c, "create_group", realm=REALM, name="e2e-writer-group",
                       dry_run=False, confirm=True)
        check("create_group executes", r["success"], r)
        groups = (await read(c, "list_groups", realm=REALM))["data"]
        grp = next((g for g in groups if g["name"] == "e2e-writer-group"), None)
        check("created group is readable", grp is not None, [g["name"] for g in groups])
        gid = grp["id"] if grp else ""

        r = await call(c, "create_subgroup", realm=REALM, parent_group_id=gid,
                       name="e2e-child", dry_run=False, confirm=True)
        check("create_subgroup executes (hierarchy)", r["success"], r)
        kids = (await read(c, "list_group_children", realm=REALM, group_id=gid))["data"]
        check("child group is readable", any(g["name"] == "e2e-child" for g in kids), kids)

        r = await call(c, "add_user_to_group", realm=REALM, user_id=uid, group_id=gid,
                       dry_run=False, confirm=True)
        check("add_user_to_group executes", r["success"], r)
        members = (await read(c, "list_group_members", realm=REALM, group_id=gid))["data"]
        check("membership is visible", any(x["id"] == uid for x in members), members)

        section("clients")
        r = await call(c, "create_client", realm=REALM, client_id="e2e-writer-client",
                       name="E2E Writer", redirect_uris=["https://e2e.example.com/cb"],
                       dry_run=False, confirm=True)
        check("create_client executes", r["success"], r)
        cl = (await call(c, "get_client", realm=REALM, client_id="e2e-writer-client"))["data"]
        check("created client is readable", cl.get("clientId") == "e2e-writer-client", cl)
        cuuid = cl.get("id", "")

        r = await call(c, "update_client", realm=REALM, client_uuid=cuuid,
                       settings={"description": "updated by e2e"}, dry_run=False, confirm=True)
        check("update_client executes", r["success"], r)

        r = await call(c, "create_client_role", realm=REALM, client_uuid=cuuid,
                       name="e2e-client-role", dry_run=False, confirm=True)
        check("create_client_role executes", r["success"], r)
        croles = (await read(c, "list_client_roles", realm=REALM, client_uuid=cuuid))["data"]
        check("client role is readable",
              any(x["name"] == "e2e-client-role" for x in croles), croles)

        r = await call(c, "regenerate_client_secret", realm=REALM, client_uuid=cuuid,
                       dry_run=False, confirm=True, confirm_target=cuuid)
        check("regenerate_client_secret executes", r["success"], r)
        check("rotated secret is not returned",
              r["data"]["secret"] == "not returned", r["data"])

        section("identity providers")
        r = await call(c, "create_identity_provider", realm=REALM, alias="e2e-idp",
                       provider_id="oidc", display_name="E2E IdP",
                       config_values={"clientId": "x", "clientSecret": "y",
                                      "authorizationUrl": "https://idp.example.com/auth",
                                      "tokenUrl": "https://idp.example.com/token"},
                       dry_run=False, confirm=True)
        check("create_identity_provider executes", r["success"], r)
        idp = (await read(c, "get_identity_provider", realm=REALM, alias="e2e-idp"))["data"]
        check("created IdP is readable", idp.get("alias") == "e2e-idp", idp)
        check("IdP secret is redacted on read",
              idp.get("config", {}).get("clientSecret") in (None, "***"), idp.get("config"))

        section("authentication flows")
        r = await call(c, "create_authentication_flow", realm=REALM, alias="e2e-flow",
                       description="e2e", dry_run=False, confirm=True)
        check("create_authentication_flow executes", r["success"], r)
        flows = (await read(c, "list_auth_flows", realm=REALM))["data"]
        flow = next((f for f in flows if f["alias"] == "e2e-flow"), None)
        check("created flow is readable", flow is not None, [f["alias"] for f in flows])

        r = await call(c, "update_required_action", realm=REALM, alias="CONFIGURE_TOTP",
                       enabled=True, default_action=False, priority=12,
                       dry_run=False, confirm=True)
        check("update_required_action executes", r["success"], r)

        section("sessions (what Terraform cannot express)")
        r = await call(c, "logout_user_sessions", realm=REALM, user_id=uid, dry_run=False,
                       confirm=True, confirm_target=uid)
        check("logout_user_sessions executes", r["success"], r)
        r = await call(c, "clear_user_brute_force", realm=REALM, user_id=uid, dry_run=False,
                       confirm=True, confirm_target=uid)
        check("clear_user_brute_force executes", r["success"], r)
        st = (await read(c, "get_user_brute_force_status", realm=REALM, user_id=uid))["data"]
        check("brute-force lock is clear", st.get("numFailures", 0) == 0, st)

        section("negative: invalid input and permission failures")
        r = await call(c, "create_user", realm="no-such-realm", username="x",
                       dry_run=False, confirm=True)
        check("unknown realm gives a clean error", not r["success"], r)
        r = await call(c, "delete_user", realm=REALM, user_id="not-a-real-id",
                       dry_run=False, confirm=True, confirm_target="not-a-real-id")
        check("unknown id gives a clean error", not r["success"] and "Not found" in r["error"], r)
        r = await call(c, "create_realm_role", realm=REALM, name="e2e-writer-role",
                       dry_run=False, confirm=True)
        check("duplicate create reports a conflict",
              not r["success"] and "Conflict" in r["error"], r)

        section("cleanup, and verification that cleanup worked")
        cleanup = [
            ("delete_authz_or_flow", call(c, "delete_authentication_flow", realm=REALM,
                                          flow_id=(flow or {}).get("id", ""), dry_run=False,
                                          confirm=True,
                                          confirm_target=(flow or {}).get("id", ""))),
            ("delete_identity_provider", call(c, "delete_identity_provider", realm=REALM,
                                              alias="e2e-idp", dry_run=False, confirm=True,
                                              confirm_target="e2e-idp")),
            ("delete_client", call(c, "delete_client", realm=REALM, client_uuid=cuuid,
                                   dry_run=False, confirm=True, confirm_target=cuuid)),
            ("delete_realm_role", call(c, "delete_realm_role", realm=REALM,
                                       name="e2e-writer-role", dry_run=False, confirm=True,
                                       confirm_target="e2e-writer-role")),
            ("delete_group", call(c, "delete_group", realm=REALM, group_id=gid,
                                  dry_run=False, confirm=True, confirm_target=gid)),
            ("delete_user", call(c, "delete_user", realm=REALM, user_id=uid, dry_run=False,
                                 confirm=True, confirm_target=uid)),
        ]
        for name, coro in cleanup:
            r = await coro
            check(f"{name} executes", r["success"], r)

        # Verification: everything created is actually gone.
        gone = (await read(c, "list_users", realm=REALM, search="e2e-writer-user"))["data"]
        check("deleted user is gone", gone == [], gone)
        r = await call(c, "get_client", realm=REALM, client_id="e2e-writer-client")
        check("deleted client is gone", not r["success"], r)
        r = await read(c, "get_realm_role", realm=REALM, role_name="e2e-writer-role")
        check("deleted role is gone", not r["success"], r)
        groups = (await read(c, "list_groups", realm=REALM))["data"]
        check("deleted group is gone",
              not any(g["name"] == "e2e-writer-group" for g in groups),
              [g["name"] for g in groups])
        r = await read(c, "get_identity_provider", realm=REALM, alias="e2e-idp")
        check("deleted IdP is gone", not r["success"], r)
        flows = (await read(c, "list_auth_flows", realm=REALM))["data"]
        check("deleted flow is gone", not any(f["alias"] == "e2e-flow" for f in flows),
              [f["alias"] for f in flows])

        section("realm lifecycle, including the whole-realm delete")
        r = await call(c, "create_realm", realm="e2e-temp-realm", display_name="Temp",
                       dry_run=False, confirm=True)
        check("create_realm executes", r["success"], r)
        rl = (await read(c, "get_realm", realm="e2e-temp-realm"))["data"]
        check("created realm is readable", rl.get("realm") == "e2e-temp-realm", rl)
        r = await call(c, "update_realm", realm="e2e-temp-realm",
                       settings={"accessTokenLifespan": 900}, dry_run=False, confirm=True)
        check("update_realm executes", r["success"], r)
        rl = (await read(c, "get_realm", realm="e2e-temp-realm"))["data"]
        check("realm update is visible", rl.get("accessTokenLifespan") == 900, rl)
        r = await call(c, "delete_realm", realm="e2e-temp-realm", dry_run=False,
                       confirm=True, confirm_target="wrong-realm")
        check("realm delete refused on confirm_target mismatch", not r["success"], r)
        r = await call(c, "delete_realm", realm="e2e-temp-realm", dry_run=False,
                       confirm=True, confirm_target="e2e-temp-realm")
        check("delete_realm executes", r["success"], r)
        realms = (await call(c, "list_realms"))["data"]
        check("deleted realm is gone",
              not any(x["realm"] == "e2e-temp-realm" for x in realms),
              [x["realm"] for x in realms])

        section("audit trail")
        audit = (HERE / "audit-writes.jsonl").read_text()
        check("blocked calls are audited", "confirm_target_mismatch" in audit)
        check("executed calls are audited", '"outcome": "executed"' in audit)
        check("dry runs are audited", '"outcome": "dry_run"' in audit)
        check("no password reached the audit log", "Sup3rSecret!" not in audit)
        check("no client secret reached the audit log", "e2e-writer-secret" not in audit)

    print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
    if FAIL:
        print("FAILED:\n  " + "\n  ".join(FAIL))
    return 1 if FAIL else 0


sys.exit(asyncio.run(main()))
