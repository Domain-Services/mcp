"""End-to-end test: real Keycloak (TLS), real git origin, fake Bitbucket, real Terraform.

Stages:
  1. read     — every one of the 19 Admin API categories, live
  2. write    — propose client / client_scope / certificate changes as PRs
  3. gitops   — merge the PR branches and `terraform apply` them against the
                same Keycloak, then verify through the read tools that the
                objects exist. This is the full loop: propose -> merge ->
                apply -> observe.

Everything is driven through the FastMCP in-process client, so tool dispatch,
schemas and return values are exercised exactly as an MCP client would.
"""
import asyncio
import json
import os
import re
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

HERE = Path(os.environ.get("E2E_WORK", Path(__file__).parent / ".work"))
REPO = Path(__file__).resolve().parents[2]

# ---------------------------------------------------------------- fake Bitbucket
PR_STORE: list[dict] = []


class BBHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.headers.get("Authorization") != "Bearer bb-token":
            return self._send(401, {"errors": [{"message": "unauthorized"}]})
        self._send(200, {"values": PR_STORE})

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        p = json.loads(self.rfile.read(n) or b"{}")
        pr = {"id": len(PR_STORE) + 1, "title": p["title"], "description": p.get("description", ""),
              "fromRef": {"id": p["fromRef"]["id"]}, "toRef": {"id": p["toRef"]["id"]},
              "reviewers": p.get("reviewers", []),
              "links": {"self": [{"href": f"https://bb.local/pr/{len(PR_STORE) + 1}"}]}}
        PR_STORE.append(pr)
        self._send(201, pr)


srv = HTTPServer(("127.0.0.1", 0), BBHandler)
threading.Thread(target=srv.serve_forever, daemon=True).start()
BB_URL = f"http://127.0.0.1:{srv.server_port}"

KC_URL = os.environ.get("E2E_KEYCLOAK_URL", "https://localhost:18443")
os.environ.update({
    "KEYCLOAK_URL": KC_URL,
    "KEYCLOAK_REALM": "master",
    "KEYCLOAK_CLIENT_ID": "mcp-readonly",
    "KEYCLOAK_CLIENT_SECRET": "e2e-secret",
    "KEYCLOAK_CA_BUNDLE": str(HERE / "kc/certs/tls.crt"),
    "KEYCLOAK_TF_REPO_URL": str(HERE / "tf-origin"),
    "KEYCLOAK_TF_REPO_PATH": str(HERE / "tf-checkout"),
    "BITBUCKET_BASE_URL": BB_URL,
    "BITBUCKET_PROJECT_KEY": "IAM",
    "BITBUCKET_REPO_SLUG": "keycloak-terraform",
    "BITBUCKET_TOKEN": "bb-token",
    "KEYCLOAK_AUDIT_LOG_PATH": str(HERE / "audit.jsonl"),
    "LOG_LEVEL": "WARNING",
    "GIT_AUTHOR_NAME": "e2e", "GIT_AUTHOR_EMAIL": "e2e@test",
    "GIT_COMMITTER_NAME": "e2e", "GIT_COMMITTER_EMAIL": "e2e@test",
})
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(Path(__file__).parent))

from catalog_sweep import EXPECTED_DENIED, EXPECTED_NOTFOUND, EXPECTED_UNRESOLVED, FEATURE_GATED, sweep  # noqa: E402
from fastmcp import Client  # noqa: E402

import app.main as m  # noqa: E402
from app.catalog import CATEGORIES, ENDPOINTS  # noqa: E402
from app.catalog import SECRET_ENDPOINTS as EXPECTED_SECRET_OPS  # noqa: E402

PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"{'PASS' if cond else 'FAIL'}  {name}"
          + (f"\n        -> {str(detail)[:400]}" if detail and not cond else ""))


def section(title):
    print(f"\n--- {title} " + "-" * max(0, 60 - len(title)))


async def call(c, tool, **kw):
    res = await c.call_tool(tool, kw)
    return res.structured_content or json.loads(res.content[0].text)


def git(*args, cwd=None):
    return subprocess.run(["git", *args], cwd=str(cwd or HERE), capture_output=True, text=True)


def terraform(*args, cwd):
    return subprocess.run(["terraform", *args], cwd=str(cwd), capture_output=True, text=True,
                          env={**os.environ, "TF_IN_AUTOMATION": "1", "CHECKPOINT_DISABLE": "1"})


LOGS: list = []


async def _log_handler(msg):
    """Collect notifications/message exactly as an MCP client receives them."""
    LOGS.append(msg)


async def main():
    async with Client(m.mcp, log_handler=_log_handler) as c:
        tools = sorted(t.name for t in await c.list_tools())

        section("registration")
        check("16 tools registered with write gates closed", len(tools) == 16, tools)
        check("no write tool is exposed by default",
              not any(t.startswith(("create_", "update_", "delete_", "reset_", "logout_",
                                    "regenerate_", "add_", "remove_", "set_", "clear_"))
                      for t in tools),
              sorted(tools))
        r = await call(c, "list_write_capabilities")
        check("capabilities report every gate closed",
              r["data"]["global_enabled"] is False
              and not any(v["enabled"] for v in r["data"]["namespaces"].values()),
              r["data"])
        check("capabilities still list what the gates would expose",
              sum(len(v["tools"]) for v in r["data"]["namespaces"].values()) == 42,
              r["data"])
        r = await call(c, "list_keycloak_operations")
        check("catalog exposes 148 ops / 19 categories",
              r["data"]["total_operations"] == 148 and len(r["data"]["categories"]) == 19, r)

        section("stage 0: what we are actually testing against")
        version = os.environ.get("E2E_KC_VERSION", "unknown")
        image = os.environ.get("E2E_KC_IMAGE", "unknown")
        print(f"        Keycloak {version}  ({image})")
        check("server version is the one the suite targets",
              version.startswith("26.6"), f"{version} from {image}")
        check("version is reported, not assumed", version != "unknown", version)

        section("stage 0b: tool metadata reaches the client")
        listed = {t.name: t for t in await c.list_tools()}
        annotated = [t for t in listed.values() if t.annotations]
        check("every tool carries ToolAnnotations", len(annotated) == len(listed),
              sorted(n for n, t in listed.items() if not t.annotations))
        reads = ["list_realms", "keycloak_read", "get_client", "find_user",
                 "list_write_capabilities", "render_resource_tf"]
        check("reads declare readOnly and a closed world",
              all(listed[n].annotations.readOnlyHint is True
                  and listed[n].annotations.openWorldHint is False for n in reads),
              {n: listed[n].annotations for n in reads})
        pd = listed["propose_deletion"].annotations
        check("propose_deletion is destructive and open-world",
              pd.destructiveHint is True and pd.openWorldHint is True, pd)
        schemas = {n: t.outputSchema for n, t in listed.items() if t.outputSchema}
        check("every tool declares a typed envelope", len(schemas) == len(listed),
              sorted(set(listed) - set(schemas)))
        check("the envelope names the fields a client branches on",
              all({"success", "data", "error", "error_code"} <= set(sc["properties"])
                  for sc in schemas.values()),
              {n: sorted(sc.get("properties", {})) for n, sc in list(schemas.items())[:2]})
        check("read tools declare the truncation field",
              "truncation" in schemas["keycloak_read"]["properties"],
              schemas["keycloak_read"])
        check("success is required",
              all(sc.get("required") == ["success"] for sc in schemas.values()))

        pc = listed["propose_change"].annotations
        check("propose_change is not destructive but is open-world",
              pc.destructiveHint is False and pc.openWorldHint is True, pc)

        section("stage 1: reads, every category live")
        await call(c, "sync_terraform_repo")
        realm = "corp"
        uuid = (await call(c, "resolve_client_uuid", realm=realm,
                           client_id="payments-api"))["data"]["client_uuid"]
        user_id = (await call(c, "find_user", realm=realm, search_text="alice"))["data"][0]["id"]
        role_id = (await call(c, "keycloak_read", operation="get_realm_role",
                              params={"realm": realm, "role_name": "corp-admin"}))["data"]["id"]

        # One representative operation per category, executed for real.
        probes = {
            "attack_detection": ("get_user_brute_force_status", {"realm": realm, "user_id": user_id}),
            "authentication": ("list_auth_flows", {"realm": realm}),
            "certificates": ("get_client_key_info",
                             {"realm": realm, "client_uuid": uuid, "attr": "jwt.credential"}),
            "client_registration_policy": ("list_client_registration_policy_providers", {"realm": realm}),
            "client_role_mappings": ("get_user_client_role_mappings",
                                     {"realm": realm, "user_id": user_id, "client_id": uuid}),
            "client_scopes": ("list_client_scopes", {"realm": realm}),
            "clients": ("list_clients", {"realm": realm}),
            "component": ("list_components", {"realm": realm}),
            "groups": ("list_groups", {"realm": realm}),
            "identity_providers": ("list_identity_providers", {"realm": realm}),
            "key": ("get_realm_keys", {"realm": realm}),
            "organizations": ("list_organizations", {"realm": realm}),
            "protocol_mappers": ("list_client_protocol_mappers", {"realm": realm, "client_uuid": uuid}),
            "realms": ("get_realm", {"realm": realm}),
            "roles": ("list_realm_roles", {"realm": realm}),
            "roles_by_id": ("get_role_by_id", {"realm": realm, "role_id": role_id}),
            "scope_mappings": ("get_client_scope_mappings_all", {"realm": realm, "client_uuid": uuid}),
            "users": ("list_users", {"realm": realm}),
        }
        for cat, (op, params) in probes.items():
            r = await call(c, "keycloak_read", operation=op, params=params)
            # organizations/certificates depend on an optional feature or on
            # per-client config; a clean "not found"/"forbidden" is a pass — a
            # crash, or a failure anywhere else, is not.
            tolerated = (not r["success"] and cat in {"organizations", "certificates"}
                         and ("Not found" in r.get("error", "")
                              or "Forbidden" in r.get("error", "")))
            check(f"read {cat:27s} {op}", r["success"] or tolerated, r)

        r = await call(c, "keycloak_read", operation="list_client_initial_access_tokens",
                       params={"realm": realm})
        check("read client_initial_access       blocked as secret-bearing",
              not r["success"] and "credential material" in r["error"], r)
        check("all 19 categories covered", len(probes) + 1 == len(CATEGORIES), len(CATEGORIES))

        section("stage 1e: catalog sweep — every resolvable operation")
        from app.tools.keycloak_read import execute as _exec
        sw = sweep(lambda op, p: _exec(op, p))
        total = sum(len(v) for v in sw.values())
        print(f"        {len(sw['ok'])} ok / {len(sw['notfound'])} notfound / "
              f"{len(sw['denied'])} denied / {len(sw['skipped'])} skipped "
              f"/ {len(sw['BAD'])} bad   (of {total})")
        check("sweep accounted for all 148 operations", total == len(ENDPOINTS), total)
        check("no malformed requests (wrong path or param wire name)",
              not sw["BAD"], "\n".join(sw["BAD"]))
        check("sweep executed a substantial share of the catalog",
              len(sw["ok"]) >= 133, len(sw["ok"]))

        # Everything not executed must be explained. An unexplained 404, 403 or
        # unresolved fixture is a gap, not a footnote.
        unexpected_nf = [x for x in sw["notfound"]
                         if x.split(" ")[0] not in EXPECTED_NOTFOUND
                         and x.split(" ")[0] not in FEATURE_GATED and "by design" not in x]
        unexpected_dn = [x for x in sw["denied"] if x not in EXPECTED_DENIED]
        unresolved = [x for x in sw["skipped"] if "secret-bearing" not in x
                      and x.split(" ")[0] not in EXPECTED_UNRESOLVED]
        check("every 404 is on the known-unavailable list", not unexpected_nf, unexpected_nf)
        check("every 403 is a deliberate role we withhold", not unexpected_dn, unexpected_dn)
        check("every operation's fixtures resolve", not unresolved, unresolved)
        for label in ("notfound", "denied", "skipped"):
            if sw[label]:
                print(f"        [{label}] " + ", ".join(sw[label][:60]))

        section("stage 1f: secret gating actually gates, and redaction actually redacts")
        r = await call(c, "keycloak_read", operation="get_client_secret",
                       params={"realm": realm, "client_uuid": uuid})
        check("secret op blocked while the flag is off",
              not r["success"] and "credential material" in r["error"], r)
        from app import config as _cfg
        from app.tools.keycloak_read import execute as _ex
        _cfg.settings.allow_secret_reads = True
        try:
            for op in sorted(EXPECTED_SECRET_OPS):
                params = {"realm": realm}
                if op in ("get_client_secret", "get_rotated_client_secret",
                          "get_client_registration_access_token"):
                    params["client_uuid"] = uuid
                if op == "list_user_credentials":
                    params["user_id"] = user_id
                try:
                    data = _ex(op, params)
                    blob = json.dumps(data)
                    check(f"secret op {op} runs when enabled, still redacted",
                          "***" in blob or blob in ("null", "[]", "{}"), blob[:200])
                except Exception as exc:  # 404 is fine; a 400/500 is not
                    check(f"secret op {op} runs when enabled, still redacted",
                          "Not found" in str(exc), str(exc)[:200])
        finally:
            _cfg.settings.allow_secret_reads = False
        r = await call(c, "keycloak_read", operation="get_client_secret",
                       params={"realm": realm, "client_uuid": uuid})
        check("secret op blocked again after the flag is off", not r["success"], r)

        section("stage 1a: truncation is announced, never silent")
        from app import config as _cfg
        original = _cfg.settings.max_results
        _cfg.settings.max_results = 2
        try:
            r = await call(c, "keycloak_read", operation="list_clients",
                           params={"realm": realm})
            t = r.get("truncation") or {}
            check("a cut list says it was cut",
                  len(r["data"]) == 2 and t.get("truncated") is True
                  and t.get("reason") == "row_limit", r)
            check("and says how to get the next page",
                  t.get("next_params", {}).get("first") == 2 and "hint" in t, t)
            r = await call(c, "list_clients", realm=realm)
            check("shortcut tools pass the notice through too",
                  (r.get("truncation") or {}).get("truncated") is True, r)
        finally:
            _cfg.settings.max_results = original
        r = await call(c, "keycloak_read", operation="list_clients", params={"realm": realm})
        check("an untruncated response carries no notice",
              "truncation" not in r and len(r["data"]) > 2, r)

        r = await call(c, "keycloak_read", operation="list_clientz", params={"realm": realm})
        check("errors carry a machine-readable code",
              r.get("error_code") == "unknown_operation" and r.get("retryable") is False, r)
        r = await call(c, "keycloak_read", operation="get_realm_role", params={"realm": realm})
        check("bad params are classified as invalid_params",
              r.get("error_code") == "invalid_params", r)

        section("stage 1b: the operations the OSS survey made me add")
        r = await call(c, "keycloak_read", operation="get_client_service_account_user",
                       params={"realm": realm, "client_uuid": uuid})
        check("service account user resolvable", r["success"] and r["data"].get("username"), r)
        r = await call(c, "keycloak_read", operation="generate_example_access_token",
                       params={"realm": realm, "client_uuid": uuid, "userId": user_id})
        check("example access token rendered by RHBK", r["success"] and "aud" in (r["data"] or {}), r)
        r = await call(c, "keycloak_read", operation="list_client_default_scopes",
                       params={"realm": realm, "client_uuid": uuid})
        check("client default scopes", r["success"] and len(r["data"]) > 0, r)
        r = await call(c, "keycloak_read", operation="list_admin_events", params={"realm": realm})
        check("admin events readable", r["success"], r)
        r = await call(c, "keycloak_read", operation="list_realm_role_users",
                       params={"realm": realm, "role_name": "corp-admin"})
        check("role -> users blast radius", r["success"], r)

        section("stage 1d: shortcut tools")
        r = await call(c, "keycloak_health")
        check("keycloak_health authenticates over TLS",
              r["success"] and realm in r["data"]["visible_realms"]
              and r["data"]["read_operations"] == 148
              and r["data"]["secret_reads_enabled"] is False, r)
        r = await call(c, "list_realms")
        check("list_realms", r["success"] and any(x["realm"] == realm for x in r["data"]), r)
        r = await call(c, "list_clients", realm=realm)
        ids = [x["clientId"] for x in r["data"]]
        check("list_clients returns seeded clients", {"payments-api", "legacy-portal"} <= set(ids), ids)
        check("list_clients summarises (no 60-key blob)", all(len(x) <= 12 for x in r["data"]), r["data"][:1])
        r = await call(c, "list_clients", realm=realm, search_text="payments-api")
        check("list_clients clientId filter", [x["clientId"] for x in r["data"]] == ["payments-api"], r)

        section("stage 1c: dispatcher error handling")
        r = await call(c, "keycloak_read", operation="list_clientz", params={"realm": realm})
        check("unknown operation suggests alternatives",
              not r["success"] and "Did you mean" in r["error"], r)
        r = await call(c, "keycloak_read", operation="get_realm_role", params={"realm": realm})
        check("missing param names what is required",
              not r["success"] and "requires: role_name" in r["error"], r)
        r = await call(c, "keycloak_read", operation="list_clients",
                       params={"realm": realm, "bogus": 1})
        check("unexpected param rejected", not r["success"] and "does not accept: bogus" in r["error"], r)
        r = await call(c, "list_keycloak_operations", search_text="service account")
        check("operation search works", r["success"] and any(
            e["operation"] == "get_client_service_account_user" for e in r["data"]), r)
        r = await call(c, "get_client", realm=realm, client_id="payments-api")
        check("client secret redacted from representation",
              r["data"].get("secret") in (None, "***"), r["data"].get("secret"))

        section("stage 2: propose changes as Terraform PRs")
        r = await call(c, "list_resource_templates")
        types = {e["resource_type"] for e in r["data"]}
        shipped = {"realm", "client", "saml_client", "client_scope", "protocol_mapper",
                   "realm_role", "client_role", "group", "identity_provider",
                   "authentication_flow", "required_action", "certificate",
                   "authorization", "user"}
        check(f"all {len(shipped)} shipped templates discovered", types >= shipped,
              sorted(shipped - types))

        # Every shipped template must render with no placeholder left behind.
        sample = {
            "realm_name": "corp2", "display_name": "Corp", "login_theme": "keycloak",
            "sso_session_idle_timeout": "30m", "sso_session_max_lifespan": "10h",
            "access_token_lifespan": "5m", "realm": realm,
            "client_name": "sample-api", "redirect_uri": "https://s.example.com/cb",
            "web_origin": "https://s.example.com", "entity_id": "urn:sample",
            "acs_url": "https://s.example.com/saml", "scope_name": "sample-scope",
            "description": "sample", "consent_text": "Access sample",
            "mapper_name": "sample-aud", "client_uuid": uuid, "audience": "sample-api",
            "role_name": "sample-role", "group_name": "sample-group", "role_id": role_id,
            "alias": "sample-idp", "authorization_url": "https://idp/auth",
            "token_url": "https://idp/token", "idp_client_id": "sample",
            "flow_alias": "sample-flow", "authenticator": "auth-username-password-form",
            "requirement": "REQUIRED", "action_alias": "CONFIGURE_TOTP",
            "default_action": "false", "priority": "150", "keystore_name": "sample-key",
            "key_size": "2048", "resource_server_id": uuid, "resource_name": "sample-res",
            "uri": "/api/*", "username": "sample-user", "email": "s@example.com",
            "first_name": "Sam", "last_name": "Ple",
        }
        for rtype in sorted(shipped):
            desc = await call(c, "describe_resource_template", resource_type=rtype)
            needed = desc["data"]["variables"]
            missing = [v for v in needed if v not in sample]
            if missing:
                check(f"template {rtype} has sample values", False, missing)
                continue
            rr = await call(c, "render_resource_tf", resource_type=rtype, name="sample",
                            values={k: sample[k] for k in needed})
            check(f"template {rtype} renders",
                  rr["success"] and "{{" not in rr["data"]["content"], rr)

        r = await call(c, "describe_resource_template", resource_type="client_scope")
        check("client_scope template variables",
              r["data"]["variables"] == ["scope_name", "realm", "description", "consent_text"], r)
        check("client_scope target dir pluralised", r["data"]["target_dir"] == "client_scopes", r)

        r = await call(c, "render_resource_tf", resource_type="client", name="preview-only",
                       values={"client_name": "preview-only", "realm": realm,
                               "display_name": "Preview",
                               "redirect_uri": "https://p.example.com/cb",
                               "web_origin": "https://p.example.com"})
        check("render_resource_tf previews without touching git",
              r["success"] and not r["data"]["exists"]
              and re.search(r'client_id\s*=\s*"preview-only"', r["data"]["content"]), r)
        check("render wrote nothing",
              not (HERE / "tf-checkout/clients/preview-only.tf").exists())

        # -- create a client
        cvals = {"client_name": "billing-api", "realm": realm,
                 "display_name": "Billing API",
                 "redirect_uri": "https://billing.example.com/cb",
                 "web_origin": "https://billing.example.com"}
        r = await call(c, "propose_change", resource_type="client", name="billing-api", values=cvals)
        check("create client: dry run by default",
              r["data"]["dry_run"] and r["data"]["mode"] == "create", r)
        r = await call(c, "propose_change", resource_type="client", name="billing-api", values=cvals,
                       realm=realm, justification="Billing needs an OIDC client.",
                       reviewers=["iam-lead"], dry_run=False)
        check("create client: PR opened",
              r["success"] and r["data"]["path"] == "clients/billing-api.tf", r)

        # -- change a client scope (update path)
        svals = {"scope_name": "billing-scope", "realm": realm,
                 "description": "Billing claims", "consent_text": "Access billing"}
        r = await call(c, "propose_change", resource_type="client_scope", name="billing-scope",
                       values=svals, dry_run=False)
        check("create client_scope: PR opened", r["success"], r)
        r = await call(c, "propose_change", resource_type="client_scope", name="billing-scope",
                       values=svals, dry_run=True)
        check("unchanged update refused", not r["success"] and "already matches" in r["error"], r)
        svals2 = {**svals, "description": "Billing claims v2"}
        r = await call(c, "propose_change", resource_type="client_scope", name="billing-scope",
                       values=svals2)
        check("re-proposing an open PR needs allow_update",
              not r["success"] and "allow_update=true" in r["error"]
              and "proposal branch" in r["error"], r)
        r = await call(c, "propose_change", resource_type="client_scope", name="billing-scope",
                       values=svals2, allow_update=True)
        check("amend dry run returns a diff",
              r["data"]["mode"] == "amend" and "-  description" in r["data"]["diff"]
              and "+  description" in r["data"]["diff"], r["data"].get("diff"))

        # -- change a certificate (realm signing key rotation)
        kvals = {"keystore_name": "rsa-2026", "realm": realm, "key_size": "2048", "priority": "150"}
        r = await call(c, "propose_change", resource_type="certificate", name="rsa-2026",
                       values=kvals, dry_run=False)
        check("rotate certificate: PR opened", r["success"], r)
        check("branch names namespaced by resource type",
              {p["fromRef"]["id"] for p in PR_STORE} == {
                  "refs/heads/keycloak/client/billing-api",
                  "refs/heads/keycloak/client_scope/billing-scope",
                  "refs/heads/keycloak/certificate/rsa-2026"},
              [p["fromRef"]["id"] for p in PR_STORE])

        # Amending an open PR must reuse it, not open a second one.
        r = await call(c, "propose_change", resource_type="client", name="billing-api",
                       values={**cvals, "display_name": "Billing API v2"},
                       allow_update=True, dry_run=False)
        check("amending an open PR reuses it, no duplicate",
              r["success"] and r["data"].get("duplicate") and len(PR_STORE) == 3, r)

        section("stage 2c: deletion requires an explicit confirm")
        r = await call(c, "propose_deletion", resource_type="client", name="never-applied",
                       confirm="wrong-name")
        check("deletion blocked when confirm does not match",
              not r["success"] and "requires confirm" in r["error"], r)
        r = await call(c, "propose_deletion", resource_type="client", name="does-not-exist",
                       confirm="does-not-exist")
        check("deleting a missing file is refused, not silently ok",
              not r["success"] and "nothing to remove" in r["error"], r)
        r = await call(c, "propose_deletion", resource_type="client", name="never-applied",
                       confirm="never-applied")
        check("deletion dry run reports what would go",
              r["success"] and r["data"]["dry_run"] and r["data"]["mode"] == "delete"
              and "never-applied" in r["data"]["removed_content"], r)
        r = await call(c, "propose_deletion", resource_type="client", name="never-applied",
                       confirm="never-applied", justification="Superseded.",
                       dry_run=False)
        check("deletion PR opened", r["success"] and r["data"]["path"]
              == "clients/never-applied.tf", r)
        removal = [p for p in PR_STORE
                   if p["fromRef"]["id"].endswith("/remove-never-applied")]
        check("removal PR is on its own branch", len(removal) == 1, [p["fromRef"] for p in PR_STORE])
        check("removal PR warns about destruction",
              "destroys the live resource" in removal[0]["description"], removal[0]["description"])
        out = git("--git-dir", str(HERE / "tf-origin"), "show", "--stat", "--format=%s",
                  "keycloak/client/remove-never-applied")
        check("removal commit deletes exactly one file",
              out.returncode == 0 and out.stdout.count("|") == 1
              and "clients/never-applied.tf" in out.stdout, out.stdout)

        section("stage 2b: write-path guardrails")
        r = await call(c, "propose_change", resource_type="client", name="x-api",
                       values={**cvals, "redirect_uri": '${file("/etc/passwd")}'})
        check("HCL injection rejected", not r["success"] and "must not contain" in r["error"], r)
        r = await call(c, "propose_change", resource_type="client", name="../../etc/passwd",
                       values=cvals)
        check("path traversal rejected", not r["success"], r)
        r = await call(c, "propose_change", resource_type="nonexistent", name="x", values={})
        check("unknown resource type lists the real ones",
              not r["success"] and "Available:" in r["error"], r)
        r = await call(c, "propose_change", resource_type="client", name="x-api", values=cvals,
                       target_branch="production")
        check("disallowed target branch rejected", not r["success"] and "not allowed" in r["error"], r)
        r = await call(c, "propose_change", resource_type="client", name="x-api",
                       values={k: v for k, v in cvals.items() if k != "realm"})
        check("missing template var rejected", not r["success"] and "Missing values" in r["error"], r)
        r = await call(c, "propose_change", resource_type="client", name="x-api",
                       values={**cvals, "typo": "x"})
        check("unknown template var rejected", not r["success"] and "Unknown values" in r["error"], r)

        section("stage 3: merge the PRs and terraform apply against Keycloak")
        # Simulate the pipeline: merge each proposed branch into main.
        work = HERE / "tf-apply"
        subprocess.run(["rm", "-rf", str(work)], check=False)
        git("clone", "-q", str(HERE / "tf-origin"), str(work))
        for pr in PR_STORE:
            b = pr["fromRef"]["id"].removeprefix("refs/heads/")
            out = git("merge", "--no-edit", f"origin/{b}", cwd=work)
            check(f"merge {b}", out.returncode == 0, out.stderr)
        # The two seed files stand for resources already tracked in a state file
        # we do not have locally; applying them would try to re-create a client
        # that exists. Drop them so the simulation applies only the merged changes.
        for stale in ("clients/payments-api.tf", "clients/never-applied.tf"):
            (work / stale).unlink(missing_ok=True)
        # Terraform does NOT recurse into subdirectories: a root-level apply would
        # silently ignore clients/*.tf and report "no changes". Real repos either
        # keep everything at the root or run terraform per directory; the
        # simulation does the latter, one state per resource directory.
        provider = f'''
terraform {{
  required_providers {{
    keycloak = {{ source = "keycloak/keycloak", version = "~> 5.0" }}
  }}
}}
provider "keycloak" {{
  client_id                = "admin-cli"
  username                 = "admin"
  password                 = "admin"
  url                      = "{KC_URL}"
  tls_insecure_skip_verify = true
}}
'''
        for d in ("clients", "client_scopes", "certificates"):
            rd = work / d
            check(f"{d}/ present after merge", rd.is_dir(), sorted(p.name for p in work.iterdir()))
            (rd / "provider.tf").write_text(provider)
            out = terraform("init", "-no-color", "-input=false", cwd=rd)
            if out.returncode != 0:  # provider download is the one flaky step
                out = terraform("init", "-no-color", "-input=false", "-upgrade", cwd=rd)
            check(f"terraform init {d}", out.returncode == 0, out.stdout[-500:] + out.stderr[-500:])
            out = terraform("validate", "-no-color", cwd=rd)
            check(f"rendered {d} is valid HCL", out.returncode == 0, out.stdout + out.stderr)
            out = terraform("apply", "-no-color", "-auto-approve", "-input=false", cwd=rd)
            check(f"terraform apply {d}", out.returncode == 0,
                  out.stdout[-1200:] + out.stderr[-1200:])
            # An apply that succeeds while creating nothing is a false pass.
            check(f"apply {d} created a resource", "1 added" in out.stdout, out.stdout[-800:])

        section("stage 3b: verify applied state through the read tools")
        r = await call(c, "get_client", realm=realm, client_id="billing-api")
        check("applied client is live",
              r["success"] and r["data"]["redirectUris"] == ["https://billing.example.com/cb"], r)
        r = await call(c, "keycloak_read", operation="list_client_scopes", params={"realm": realm})
        check("applied client scope is live",
              any(s.get("name") == "billing-scope" for s in r["data"]),
              [s.get("name") for s in r["data"]])
        # The applied keystore shows up as a KeyProvider component. (Keycloak's
        # /keys view does not list a second RS256 provider on 26.0 — a server-side
        # quirk, so assert against the component, which is the authoritative view.)
        r = await call(c, "keycloak_read", operation="list_components", params={"realm": realm})
        ks = [x for x in r["data"] if x.get("name") == "rsa-2026"]
        check("rotated keystore is live at the new priority",
              bool(ks) and ks[0]["config"]["priority"] == ["150"], ks or r["data"])
        r = await call(c, "keycloak_read", operation="get_realm_keys", params={"realm": realm})
        check("realm keys still readable after rotation", r["success"], r)

        # A merged PR is only visible to drift detection once it is on the remote.
        git("push", "-q", "origin", "HEAD:main", cwd=work)
        await call(c, "sync_terraform_repo")
        r = await call(c, "list_untracked_clients", realm=realm)
        check("drift: billing-api now tracked, legacy-portal still not",
              "billing-api" not in r["data"]["untracked_in_git"]
              and "legacy-portal" in r["data"]["untracked_in_git"], r["data"])

        section("stage 3c: MCP logging utility (spec 2025-11-25)")
        check("client received notifications/message", len(LOGS) > 0, len(LOGS))
        levels = {getattr(x, "level", None) for x in LOGS}
        valid = {"debug", "info", "notice", "warning", "error", "critical", "alert", "emergency"}
        check("all levels are RFC 5424 severities", levels <= valid, levels)
        loggers = {getattr(x, "logger", None) for x in LOGS}
        check("one consistent logger name", loggers == {"keycloak-mcp"}, loggers)
        blob = json.dumps([{"level": getattr(x, "level", None),
                            "logger": getattr(x, "logger", None),
                            "data": getattr(x, "data", None)} for x in LOGS], default=str)
        # Spec: log messages MUST NOT contain credentials or secrets.
        for secret in ("e2e-secret", "bb-token", "Bearer "):
            check(f"no {secret!r} leaked into log notifications", secret not in blob,
                  blob[:300])
        check("the PR flow reported progress to the client",
              "Created branch" in blob and "Pushed" in blob and "Pull request opened" in blob,
              blob[-600:])
        check("significant events are not starved by debug chatter",
              sum(1 for x in LOGS if getattr(x, "level", "") == "notice") >= 1,
              [getattr(x, "level", "") for x in LOGS])

        section("stage 4: hygiene")
        branch = git("rev-parse", "--abbrev-ref", "HEAD", cwd=HERE / "tf-checkout").stdout.strip()
        check("checkout left on main", branch == "main", branch)
        status = git("status", "--porcelain", cwd=HERE / "tf-checkout").stdout.strip()
        check("checkout left clean", status == "", status)
        audit = (HERE / "audit.jsonl").read_text()
        check("audit log records the PRs", audit.count("create_pull_request") >= 3)
        check("no secret in audit log", "e2e-secret" not in audit and "bb-token" not in audit)

    print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
    if FAIL:
        print("FAILED:\n  " + "\n  ".join(FAIL))
    return 1 if FAIL else 0


sys.exit(asyncio.run(main()))
