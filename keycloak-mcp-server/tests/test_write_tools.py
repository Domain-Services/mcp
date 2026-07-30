"""Every write tool's planned request: method, path and body.

A dry run is the tool's own description of what it would send, so asserting on
it catches a mistyped path or a wrong verb without touching a server — the
class of bug that otherwise only shows up as a 404 in production.
"""

import asyncio

import pytest

from app import config
from app.core import write_gate
from app.tools import keycloak_write


class CollectingMCP:
    """Captures registered tools by name so each can be invoked directly."""

    def __init__(self):
        self.tools = {}
        self.kwargs = []

    def tool(self, **kwargs):
        self.kwargs.append(kwargs)
        def deco(fn):
            self.tools[fn.__name__] = fn
            return fn
        return deco


@pytest.fixture
def wired(monkeypatch):
    """All gates open, tools registered, nothing able to reach the network."""
    monkeypatch.setattr(write_gate, "WRITE_CATALOG",
                        {ns: [] for ns in write_gate.NAMESPACES})
    monkeypatch.setattr(config.settings, "enable_writes", True)
    for ns in write_gate.NAMESPACES:
        monkeypatch.setattr(config.settings, f"enable_writes_{ns}", True)

    sent = []

    class FakeClient:
        def request(self, method, path, body=None, params=None):
            sent.append((method, path, body))
            return {"status": 204}

    monkeypatch.setattr(keycloak_write, "client", FakeClient())
    mcp = CollectingMCP()
    keycloak_write.register_write_tools(mcp)
    return mcp, sent


def plan(mcp, tool_name, /, **kwargs):
    """Invoke a tool in dry-run mode and return its planned request.

    Positional-only: several tools take a `name` argument of their own.
    """
    out = asyncio.run(mcp.tools[tool_name](**kwargs))
    assert out["success"], out
    return out["data"]


R = "corp"

# name -> (kwargs, expected method, expected path)
CASES = [
    ("create_realm", {"realm": "new"}, "POST", "/admin/realms"),
    ("update_realm", {"realm": R, "settings": {"a": 1}}, "PUT", f"/admin/realms/{R}"),
    ("delete_realm", {"realm": R}, "DELETE", f"/admin/realms/{R}"),
    ("export_realm", {"realm": R}, "POST",
     f"/admin/realms/{R}/partial-export?exportClients=true&exportGroupsAndRoles=true"),
    ("create_user", {"realm": R, "username": "u"}, "POST", f"/admin/realms/{R}/users"),
    ("update_user", {"realm": R, "user_id": "u1", "attributes": {}}, "PUT",
     f"/admin/realms/{R}/users/u1"),
    ("set_user_enabled", {"realm": R, "user_id": "u1", "enabled": False}, "PUT",
     f"/admin/realms/{R}/users/u1"),
    ("delete_user", {"realm": R, "user_id": "u1"}, "DELETE", f"/admin/realms/{R}/users/u1"),
    ("add_user_realm_roles", {"realm": R, "user_id": "u1", "roles": []}, "POST",
     f"/admin/realms/{R}/users/u1/role-mappings/realm"),
    ("remove_user_realm_roles", {"realm": R, "user_id": "u1", "roles": []}, "DELETE",
     f"/admin/realms/{R}/users/u1/role-mappings/realm"),
    ("add_user_to_group", {"realm": R, "user_id": "u1", "group_id": "g1"}, "PUT",
     f"/admin/realms/{R}/users/u1/groups/g1"),
    ("remove_user_from_group", {"realm": R, "user_id": "u1", "group_id": "g1"}, "DELETE",
     f"/admin/realms/{R}/users/u1/groups/g1"),
    ("create_group", {"realm": R, "name": "g"}, "POST", f"/admin/realms/{R}/groups"),
    ("create_subgroup", {"realm": R, "parent_group_id": "g1", "name": "c"}, "POST",
     f"/admin/realms/{R}/groups/g1/children"),
    ("delete_group", {"realm": R, "group_id": "g1"}, "DELETE", f"/admin/realms/{R}/groups/g1"),
    ("add_group_realm_roles", {"realm": R, "group_id": "g1", "roles": []}, "POST",
     f"/admin/realms/{R}/groups/g1/role-mappings/realm"),
    ("create_client", {"realm": R, "client_id": "c"}, "POST", f"/admin/realms/{R}/clients"),
    ("update_client", {"realm": R, "client_uuid": "cu", "settings": {}}, "PUT",
     f"/admin/realms/{R}/clients/cu"),
    ("delete_client", {"realm": R, "client_uuid": "cu"}, "DELETE",
     f"/admin/realms/{R}/clients/cu"),
    ("regenerate_client_secret", {"realm": R, "client_uuid": "cu"}, "POST",
     f"/admin/realms/{R}/clients/cu/client-secret"),
    ("add_client_protocol_mapper", {"realm": R, "client_uuid": "cu", "mapper": {}}, "POST",
     f"/admin/realms/{R}/clients/cu/protocol-mappers/models"),
    ("add_client_default_scope", {"realm": R, "client_uuid": "cu", "scope_id": "s"}, "PUT",
     f"/admin/realms/{R}/clients/cu/default-client-scopes/s"),
    ("create_realm_role", {"realm": R, "name": "r"}, "POST", f"/admin/realms/{R}/roles"),
    ("create_client_role", {"realm": R, "client_uuid": "cu", "name": "r"}, "POST",
     f"/admin/realms/{R}/clients/cu/roles"),
    ("delete_realm_role", {"realm": R, "name": "r"}, "DELETE", f"/admin/realms/{R}/roles/r"),
    ("add_realm_role_composites", {"realm": R, "name": "r", "composites": []}, "POST",
     f"/admin/realms/{R}/roles/r/composites"),
    ("create_identity_provider",
     {"realm": R, "alias": "a", "provider_id": "oidc", "config_values": {}}, "POST",
     f"/admin/realms/{R}/identity-provider/instances"),
    ("update_identity_provider", {"realm": R, "alias": "a", "settings": {}}, "PUT",
     f"/admin/realms/{R}/identity-provider/instances/a"),
    ("delete_identity_provider", {"realm": R, "alias": "a"}, "DELETE",
     f"/admin/realms/{R}/identity-provider/instances/a"),
    ("add_identity_provider_mapper", {"realm": R, "alias": "a", "mapper": {}}, "POST",
     f"/admin/realms/{R}/identity-provider/instances/a/mappers"),
    ("create_authentication_flow", {"realm": R, "alias": "f"}, "POST",
     f"/admin/realms/{R}/authentication/flows"),
    ("delete_authentication_flow", {"realm": R, "flow_id": "f1"}, "DELETE",
     f"/admin/realms/{R}/authentication/flows/f1"),
    ("update_required_action", {"realm": R, "alias": "CONFIGURE_TOTP"}, "PUT",
     f"/admin/realms/{R}/authentication/required-actions/CONFIGURE_TOTP"),
    ("logout_user_sessions", {"realm": R, "user_id": "u1"}, "POST",
     f"/admin/realms/{R}/users/u1/logout"),
    ("delete_user_session", {"realm": R, "session_id": "s1"}, "DELETE",
     f"/admin/realms/{R}/sessions/s1"),
    ("logout_all_realm_sessions", {"realm": R}, "POST", f"/admin/realms/{R}/logout-all"),
    ("clear_user_brute_force", {"realm": R, "user_id": "u1"}, "DELETE",
     f"/admin/realms/{R}/attack-detection/brute-force/users/u1"),
    ("create_authz_resource", {"realm": R, "client_uuid": "cu", "name": "n"}, "POST",
     f"/admin/realms/{R}/clients/cu/authz/resource-server/resource"),
    ("create_authz_permission",
     {"realm": R, "client_uuid": "cu", "name": "n", "resources": [], "policies": []}, "POST",
     f"/admin/realms/{R}/clients/cu/authz/resource-server/permission/resource"),
    ("delete_authz_resource", {"realm": R, "client_uuid": "cu", "resource_id": "r1"},
     "DELETE", f"/admin/realms/{R}/clients/cu/authz/resource-server/resource/r1"),
]


@pytest.mark.parametrize("name,kwargs,method,path", CASES,
                         ids=[c[0] for c in CASES])
def test_planned_request_is_correct(wired, name, kwargs, method, path):
    mcp, sent = wired
    data = plan(mcp, name, **kwargs)
    assert data["dry_run"] is True
    assert data["method"] == method
    assert data["path"] == path
    assert sent == [], "a dry run must not reach the client"


def test_every_write_tool_is_covered_by_a_case(wired):
    """A new write tool without a planned-request test fails here, not in prod."""
    mcp, _ = wired
    missing = set(mcp.tools) - {c[0] for c in CASES} - {"reset_user_password", "import_realm"}
    assert missing == set(), missing


def test_password_reset_masks_the_secret_in_its_plan(wired):
    mcp, sent = wired
    data = plan(mcp, "reset_user_password", realm=R, user_id="u1", password="hunter2")
    assert data["body"]["value"] == "***"
    assert "hunter2" not in str(data)
    assert sent == []


def test_execution_sends_exactly_the_planned_request(wired):
    mcp, sent = wired
    asyncio.run(mcp.tools["create_user"](realm=R, username="u", dry_run=False, confirm=True))
    assert sent == [("POST", f"/admin/realms/{R}/users",
                     {"username": "u", "email": "", "firstName": "", "lastName": "",
                      "enabled": True})]


def test_upstream_failure_becomes_an_error_result(wired, monkeypatch):
    from app.services.keycloak_client import KeycloakError

    mcp, _ = wired

    class Failing:
        def request(self, *a, **k):
            raise KeycloakError("Conflict: already exists")

    monkeypatch.setattr(keycloak_write, "client", Failing())
    out = asyncio.run(mcp.tools["create_group"](realm=R, name="g", dry_run=False, confirm=True))
    assert out["success"] is False and "Conflict" in out["error"]


def test_destructive_tools_are_flagged_in_the_catalog(wired):
    destructive = {t["tool"] for tools in write_gate.WRITE_CATALOG.values()
                   for t in tools if t["destructive"]}
    # Anything that removes, revokes, rotates or resets must demand its target.
    for name in ("delete_realm", "delete_user", "delete_client", "delete_group",
                 "delete_realm_role", "delete_identity_provider",
                 "delete_authentication_flow", "delete_authz_resource",
                 "logout_user_sessions", "logout_all_realm_sessions",
                 "delete_user_session", "regenerate_client_secret",
                 "reset_user_password", "remove_user_realm_roles",
                 "remove_user_from_group", "clear_user_brute_force"):
        assert name in destructive, f"{name} should require confirm_target"
