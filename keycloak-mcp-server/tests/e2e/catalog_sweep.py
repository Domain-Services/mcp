"""Execute every resolvable catalog operation against a live Keycloak.

The per-category probes in test_e2e.py prove one operation per category. This
sweeps the rest: for each of the 148 GET operations it resolves real IDs from
seeded fixtures and calls it, so a wrong path or a wrong query-parameter wire
name fails here instead of in production. (That class of bug is not theoretical
— three token-preview endpoints shipped upstream with `user_id` where Keycloak
expects `userId`.)

Verdicts:
  ok       - 2xx
  notfound - 404. Legitimate for optional features/absent resources, so it is
             reported but not fatal.
  denied   - 403. The read-only service account lacks that view role.
  skipped  - a required parameter could not be resolved from the fixtures.
  BAD      - 400/405/5xx, or an unexpected exception. These are our bugs:
             a malformed request means the path or params are wrong.
"""

from __future__ import annotations

import re

from app.catalog import ENDPOINTS, SECRET_ENDPOINTS
from app.tools.keycloak_read import execute

REALM = "corp"


def build_fixtures(raw_read) -> dict:
    """Resolve real IDs from the seeded realm. *raw_read* is callable(op, params).

    Fixture probing is best-effort: an operation that cannot be resolved is
    reported as skipped by the sweep, so a probe failing here must not abort it.
    """
    def read(op, params):
        try:
            return raw_read(op, params)
        except Exception:                       # noqa: BLE001 - probe, not assertion
            return None

    f: dict[str, str] = {"realm": REALM}

    clients = read("list_clients", {"realm": REALM, "clientId": "payments-api"}) or []
    if clients:
        f["client_uuid"] = f["target_client_uuid"] = clients[0]["id"]

    users = read("list_users", {"realm": REALM, "search": "alice"}) or []
    if users:
        # Both spellings: path params use user_id, query params use the wire name.
        f["user_id"] = f["userId"] = users[0]["id"]

    role = read("get_realm_role", {"realm": REALM, "role_name": "corp-admin"}) or {}
    if role:
        f["role_name"] = role["name"]
        f["role_id"] = role["id"]

    # Client roles live in a different namespace than realm roles; the
    # /clients/{uuid}/roles/{name} paths need one of these, not "corp-admin".
    croles = sorted(read("list_client_roles", {"realm": REALM,
                                              "client_uuid": f.get("client_uuid", "")}) or [],
                    key=lambda x: x.get("name", ""))
    if croles:
        f["client_role_name"] = croles[0]["name"]

    groups = sorted(read("list_groups", {"realm": REALM}) or [],
                    key=lambda x: x.get("name", ""))
    if groups:
        f["group_id"] = groups[0]["id"]
        f["group_path"] = groups[0]["path"]

    # Keycloak returns these unordered; picking [0] made the mapper fixture
    # resolve or not depending on the run. Sort, then pick the first scope that
    # actually has mappers.
    scopes = sorted(read("list_client_scopes", {"realm": REALM}) or [],
                    key=lambda x: x.get("name", ""))
    if scopes:
        f["client_scope_id"] = scopes[0]["id"]
        for sc in scopes:
            mappers = read("list_client_scope_protocol_mappers",
                           {"realm": REALM, "client_scope_id": sc["id"]}) or []
            if mappers:
                f["client_scope_id"] = sc["id"]
                f["client_scope_mapper_id"] = sorted(mappers, key=lambda m: m["name"])[0]["id"]
                break

    idps = sorted(read("list_identity_providers", {"realm": REALM}) or [],
                  key=lambda x: x.get("alias", ""))
    if idps:
        f["idp_alias"] = idps[0]["alias"]
        m = read("list_identity_provider_mappers",
                 {"realm": REALM, "alias": idps[0]["alias"]}) or []
        if m:
            f["idp_mapper_id"] = m[0]["id"]

    flows = read("list_auth_flows", {"realm": REALM}) or []
    if flows:
        f["flow_id"] = flows[0]["id"]
        f["flow_alias"] = flows[0]["alias"]
    # Prefer an execution that actually carries a config, so the authentication
    # config endpoints have something to return.
    execs = read("get_flow_executions", {"realm": REALM, "flow_alias": "browser"}) or []
    configured = [e for e in execs if e.get("authenticationConfig")]
    if configured:
        f["execution_id"] = configured[0]["id"]
        f["authenticator_config_id"] = configured[0]["authenticationConfig"]
    elif execs:
        f["execution_id"] = execs[0].get("id", "")

    orgs = read("list_organizations", {"realm": REALM}) or []
    if orgs:
        f["org_id"] = orgs[0]["id"]
        members = read("list_organization_members", {"realm": REALM, "org_id": orgs[0]["id"]}) or []
        if members:
            f["org_member_id"] = members[0]["id"]

    ras = sorted(read("list_required_actions", {"realm": REALM}) or [],
                 key=lambda x: x.get("alias", ""))
    if ras:
        f["required_action_alias"] = ras[0]["alias"]

    comps = sorted(read("list_components", {"realm": REALM}) or [],
                   key=lambda x: x.get("id", ""))
    if comps:
        f["component_id"] = comps[0]["id"]

    cmappers = sorted(read("list_client_protocol_mappers",
                           {"realm": REALM, "client_uuid": f.get("client_uuid", "")}) or [],
                      key=lambda x: x.get("name", ""))
    if cmappers:
        f["client_mapper_id"] = cmappers[0]["id"]

    f.update({
        "kty": "RSA",
        "locale": "en",
        "key": "e2eGreeting",
        "protocol": "openid-connect",
        "attr": "jwt.credential",
        "role_container_id": REALM,
        "installation_provider_id": "keycloak-oidc-keycloak-json",
        "idp_provider_id": "oidc",
        "authenticator_provider_id": "auth-username-password-form",
    })
    return f


def resolve(endpoint, f: dict) -> dict | None:
    """Map an endpoint's path params to fixture values, path-aware.

    ``alias``, ``mapper_id``, ``id`` and ``provider_id`` mean different things
    depending on where they sit in the path, so the context decides.
    """
    path, params = endpoint.path, {}
    for p in endpoint.path_params:
        n = p["name"]
        if n == "alias":
            key = "idp_alias" if "identity-provider" in path else "required_action_alias"
        elif n == "mapper_id":
            key = "client_scope_mapper_id" if "client-scopes" in path else (
                "idp_mapper_id" if "identity-provider" in path else "client_mapper_id")
        elif n == "provider_id":
            key = ("installation_provider_id" if "installation" in path else
                   "idp_provider_id" if "identity-provider" in path else
                   "authenticator_provider_id")
        elif n == "user_id":
            key = "org_member_id" if "/organizations/" in path else "user_id"
        elif n == "id":
            key = ("flow_id" if "/flows/" in path else
                   "authenticator_config_id" if "/config" in path else None)
        elif n == "role_name":
            # Only a path rooted at the client owns client roles. "/clients/"
            # also appears in realm-role paths like
            # /roles/{role_name}/composites/clients/{client_uuid}.
            key = ("client_role_name" if "/clients/{client_uuid}/roles/" in path
                   else "role_name")
        elif n == "client_id":
            key = "client_uuid"          # these paths mean the UUID, not the clientId
        elif n == "path":
            key = "group_path"
        else:
            key = n
        if key is None or key not in f:
            return None
        params[n] = f[key]
    for p in endpoint.query_params:
        if p.get("required"):
            if p["name"] not in f:
                return None
            params[p["name"]] = f[p["name"]]
        elif p["name"] in _OPTIONAL_WORTH_SENDING and p["name"] in f:
            # e.g. the token-preview endpoints 404 with no user to render for.
            params[p["name"]] = f[p["name"]]
    params.update(_OPTIONAL_PER_ENDPOINT.get(endpoint.name, {}))
    return params


# Optional query params we send anyway, because the endpoint is useless without
# them. Global by name only where the name means the same thing everywhere:
# "type" does NOT (a component subtype on one endpoint, an EventType enum on
# list_realm_events, which 500s on a bad value), so it is scoped per endpoint.
_OPTIONAL_WORTH_SENDING = {"userId"}
_OPTIONAL_PER_ENDPOINT = {
    "list_sub_component_types": {"type": "org.keycloak.storage.UserStorageProvider"},
}

# Endpoints where Keycloak answers 400 by design, whatever we send. Listed
# explicitly so a genuine malformed-request bug still fails the sweep.
EXPECTED_400 = {
    "get_required_action_config": "no required action is configurable on a stock realm",
}

# Operations that cannot return data on a stock Keycloak 26, with the reason.
# Listed so "not executed" is never mistaken for "not checked".
# Feature-gated: Keycloak answers 501 when the feature is off. Enabled in the
# harness, so these are only expected to fail on a server without it.
FEATURE_GATED = {
    "get_client_management_permissions", "get_client_role_permissions",
    "get_group_management_permissions", "get_identity_provider_permissions",
    "get_realm_role_permissions", "get_role_by_id_permissions",
    "get_users_management_permissions",
}

EXPECTED_NOTFOUND = {
    "get_active_realm_key":
        "/keys/active/{kty} 404s for every value on KC 26 — appears to be a dead "
        "route in the upstream endpoint table",
    "get_required_action_config_description":
        "no required action is configurable on a stock realm",
}

# Require roles we deliberately do not grant a read-only service account.
EXPECTED_DENIED = {
    "get_auth_execution": "requires manage-realm",
    "test_client_nodes_available": "requires manage-clients",
    "list_organizations": (
        "Keycloak 26 has no read-only role for organizations — verified "
        "empirically: view-realm/view-users/query-groups all 403, only "
        "manage-realm returns 200"
    ),
}

# Unresolvable because the operation that would yield their ID is itself denied.
EXPECTED_UNRESOLVED = {
    "get_organization", "get_organization_identity_provider", "get_organization_member",
    "list_organization_identity_providers", "list_organization_members",
}

_STATUS = re.compile(r"HTTP (\d{3})")


def sweep(read) -> dict:
    """Run every resolvable operation. Returns verdict -> [operation names]."""
    f = build_fixtures(read)
    out: dict[str, list[str]] = {k: [] for k in ("ok", "notfound", "denied", "skipped", "BAD")}

    for name, endpoint in sorted(ENDPOINTS.items()):
        if name in SECRET_ENDPOINTS:
            out["skipped"].append(f"{name} (secret-bearing, blocked by design)")
            continue
        params = resolve(endpoint, f)
        if params is None:
            missing = [p["name"] for p in endpoint.path_params]
            out["skipped"].append(f"{name} (unresolved: {','.join(missing)})")
            continue
        try:
            execute(name, params)
            out["ok"].append(name)
        except Exception as exc:                      # noqa: BLE001 - classifying
            msg = str(exc)
            if "Not implemented on this server" in msg:
                out["notfound"].append(f"{name} (501: feature not enabled)")
            elif "Not found" in msg:
                out["notfound"].append(name)
            elif "Forbidden" in msg:
                out["denied"].append(name)
            else:
                status = _STATUS.search(msg)
                code = int(status.group(1)) if status else 0
                if code == 400 and name in EXPECTED_400:
                    out["notfound"].append(f"{name} (400 by design: {EXPECTED_400[name]})")
                else:
                    # 400/405 mean we built the request wrong: our bug.
                    out["BAD"].append(f"{name}: {msg[:300]}" if code in (400, 405) or not code
                                      else f"{name}: HTTP {code}")
    return out
