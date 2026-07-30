"""The write gate: what it withholds, and what it demands before acting."""

import asyncio

import pytest

from app import config
from app.core import write_gate
from app.services.keycloak_client import KeycloakClient, KeycloakError


class FakeMCP:
    """Records what actually got registered as a tool."""

    def __init__(self):
        self.registered = []
        self.kwargs = []

    def tool(self, **kwargs):
        self.kwargs.append(kwargs)
        def deco(fn):
            self.registered.append(fn.__name__)
            self._last = fn          # the wrapper, which is what callers exercise
            return fn
        return deco


@pytest.fixture(autouse=True)
def clean_catalog(monkeypatch):
    monkeypatch.setattr(write_gate, "WRITE_CATALOG",
                        {ns: [] for ns in write_gate.NAMESPACES})
    monkeypatch.setattr(write_gate, "_GATED", {})


def _open(monkeypatch, namespace):
    monkeypatch.setattr(config.settings, "enable_writes", True)
    monkeypatch.setattr(config.settings, f"enable_writes_{namespace}", True)


def _tool(mcp, namespace, destructive=None):
    calls = []

    @write_gate.write_tool(mcp, namespace, destructive_target=destructive)
    async def danger(target: str = "x", dry_run: bool = True, confirm: bool = False,
                     confirm_target: str = ""):
        calls.append(target)
        return {"success": True, "data": {"executed": not dry_run}}

    return calls


# ------------------------------------------------------------------ gating
def test_closed_gate_registers_nothing(monkeypatch):
    monkeypatch.setattr(config.settings, "enable_writes", False)
    mcp = FakeMCP()
    _tool(mcp, "user")
    assert mcp.registered == []
    # ...but the catalog still knows about it, so capabilities can report it.
    assert write_gate.WRITE_CATALOG["user"][0]["tool"] == "danger"


def test_global_flag_alone_is_not_enough(monkeypatch):
    monkeypatch.setattr(config.settings, "enable_writes", True)
    monkeypatch.setattr(config.settings, "enable_writes_user", False)
    mcp = FakeMCP()
    _tool(mcp, "user")
    assert mcp.registered == []


def test_namespace_flag_alone_is_not_enough(monkeypatch):
    monkeypatch.setattr(config.settings, "enable_writes", False)
    monkeypatch.setattr(config.settings, "enable_writes_user", True)
    mcp = FakeMCP()
    _tool(mcp, "user")
    assert mcp.registered == []


def test_open_gate_registers(monkeypatch):
    _open(monkeypatch, "user")
    mcp = FakeMCP()
    _tool(mcp, "user")
    assert mcp.registered == ["danger"]


def test_unknown_namespace_is_rejected():
    with pytest.raises(ValueError, match="Unknown write namespace"):
        write_gate.write_tool(FakeMCP(), "nope")


# --------------------------------------------------------------- guardrails
def test_execution_requires_confirm(monkeypatch):
    _open(monkeypatch, "user")
    mcp = FakeMCP()
    calls = _tool(mcp, "user")
    fn = mcp_last(mcp)
    out = asyncio.run(fn(target="x", dry_run=False, confirm=False))
    assert out["success"] is False and "confirm=true" in out["error"]
    assert calls == []


def test_dry_run_does_not_need_confirm(monkeypatch):
    _open(monkeypatch, "user")
    mcp = FakeMCP()
    calls = _tool(mcp, "user")
    out = asyncio.run(mcp_last(mcp)(target="x", dry_run=True))
    assert out["success"] and calls == ["x"]


def test_destructive_requires_matching_target(monkeypatch):
    _open(monkeypatch, "user")
    mcp = FakeMCP()
    calls = _tool(mcp, "user", destructive="target")
    fn = mcp_last(mcp)

    out = asyncio.run(fn(target="acct-1", dry_run=False, confirm=True, confirm_target="acct-2"))
    assert out["success"] is False and "confirm_target" in out["error"]
    assert calls == []

    out = asyncio.run(fn(target="acct-1", dry_run=False, confirm=True, confirm_target="acct-1"))
    assert out["success"] and calls == ["acct-1"]


def test_destructive_dry_run_needs_no_target(monkeypatch):
    _open(monkeypatch, "user")
    mcp = FakeMCP()
    _tool(mcp, "user", destructive="target")
    out = asyncio.run(mcp_last(mcp)(target="acct-1", dry_run=True))
    assert out["success"]


def test_exceptions_become_errors_not_crashes(monkeypatch):
    _open(monkeypatch, "user")
    mcp = FakeMCP()

    @write_gate.write_tool(mcp, "user")
    async def boom(dry_run: bool = True, confirm: bool = False):
        raise KeycloakError("upstream exploded")

    out = asyncio.run(mcp_last(mcp)(dry_run=False, confirm=True))
    assert out["success"] is False and "upstream exploded" in out["error"]


def mcp_last(mcp):
    """The wrapper FakeMCP.tool() captured, not the undecorated function."""
    return mcp._last


# ------------------------------------------------------- client-level guard
def test_client_refuses_writes_when_globally_disabled(monkeypatch):
    """Defence in depth: a tool bug must not be able to mutate a read-only server."""
    monkeypatch.setattr(config.settings, "enable_writes", False)
    monkeypatch.setattr(config.settings, "keycloak_url", "https://rhbk.test")
    with pytest.raises(KeycloakError, match="writes are disabled"):
        KeycloakClient().request("DELETE", "/admin/realms/corp")


def test_client_rejects_unsupported_methods(monkeypatch):
    monkeypatch.setattr(config.settings, "enable_writes", True)
    monkeypatch.setattr(config.settings, "keycloak_url", "https://rhbk.test")
    with pytest.raises(KeycloakError, match="Unsupported method"):
        KeycloakClient().request("PATCH", "/admin/realms/corp")


def test_capabilities_report_closed_gates(monkeypatch):
    monkeypatch.setattr(config.settings, "enable_writes", False)
    mcp = FakeMCP()
    write_gate.register_gate_tools(mcp)
    assert "list_write_capabilities" in mcp.registered
    data = mcp._last()["data"]
    assert data["global_enabled"] is False
    assert set(data["namespaces"]) == set(write_gate.NAMESPACES)
    assert all(not v["enabled"] for v in data["namespaces"].values())


# ------------------------------------------------- chart / code consistency
def test_helm_profiles_cover_exactly_the_code_namespaces():
    """A namespace added in code but missing from the chart ships unreachable."""
    import re
    from pathlib import Path

    chart = Path(__file__).resolve().parents[1] / "helm/keycloak-mcp-server"
    for name in ("values.yaml", "values-writes-runtime.yaml", "values-writes-all.yaml"):
        text = (chart / name).read_text()
        block = text[text.index("writes:"):]
        # stop at the next top-level key
        block = re.split(r"\n(?=\S)", block)[0]
        keys = set(re.findall(r"^\s{2}(\w+):", block, re.M)) - {"enabled"}
        assert keys == set(write_gate.NAMESPACES), f"{name}: {keys ^ set(write_gate.NAMESPACES)}"


def test_default_chart_values_ship_every_gate_closed():
    """The shipped default must not expose a single write tool."""
    import re
    from pathlib import Path

    text = (Path(__file__).resolve().parents[1]
            / "helm/keycloak-mcp-server/values.yaml").read_text()
    block = re.split(r"\n(?=\S)", text[text.index("writes:"):])[0]
    assert "true" not in block, block


def test_runtime_profile_opens_only_what_terraform_cannot_express():
    import re
    from pathlib import Path

    text = (Path(__file__).resolve().parents[1]
            / "helm/keycloak-mcp-server/values-writes-runtime.yaml").read_text()
    block = re.split(r"\n(?=\S)", text[text.index("writes:"):])[0]
    on = {k for k, v in re.findall(r"^\s{2}(\w+):\s*(\w+)", block, re.M) if v == "true"}
    assert on == {"enabled", "session", "user"}, on


# ------------------------------------------------------------- annotations
def test_write_tools_declare_themselves_not_read_only(monkeypatch):
    _open(monkeypatch, "user")
    mcp = FakeMCP()
    _tool(mcp, "user")
    ann = mcp.kwargs[-1]["annotations"]
    assert ann.readOnlyHint is False
    assert ann.openWorldHint is False, "one Keycloak, named in config"


def test_destructive_tools_are_annotated_destructive(monkeypatch):
    _open(monkeypatch, "user")
    mcp = FakeMCP()
    _tool(mcp, "user", destructive="target")
    assert mcp.kwargs[-1]["annotations"].destructiveHint is True


def test_non_destructive_tools_are_not(monkeypatch):
    _open(monkeypatch, "user")
    mcp = FakeMCP()
    _tool(mcp, "user")
    assert mcp.kwargs[-1]["annotations"].destructiveHint is False


def test_idempotency_is_per_tool_not_uniform(monkeypatch):
    """It decides whether a client retries, so a blanket answer would be wrong."""
    _open(monkeypatch, "client")
    mcp = FakeMCP()

    @write_gate.write_tool(mcp, "client", destructive_target="client_uuid")
    async def regenerate_client_secret(client_uuid: str = "c", dry_run: bool = True,
                                       confirm: bool = False, confirm_target: str = ""):
        return {"success": True}

    @write_gate.write_tool(mcp, "client", destructive_target="client_uuid")
    async def delete_client(client_uuid: str = "c", dry_run: bool = True,
                            confirm: bool = False, confirm_target: str = ""):
        return {"success": True}

    anns = [k["annotations"] for k in mcp.kwargs]
    # Rotation mints a new secret every call; deletion converges.
    assert anns[0].idempotentHint is False, "regenerate_client_secret is not idempotent"
    assert anns[1].idempotentHint is True, "delete_client is idempotent"


def test_tags_identify_namespace_and_risk(monkeypatch):
    _open(monkeypatch, "session")
    mcp = FakeMCP()
    _tool(mcp, "session", destructive="target")
    tags = mcp.kwargs[-1]["tags"]
    assert {"write", "ns:session", "destructive"} <= tags


def test_every_idempotent_name_is_a_real_tool():
    """A typo in IDEMPOTENT_TOOLS would silently mark a tool non-idempotent."""
    import os

    os.environ["MCP_ENABLE_WRITES"] = "true"
    for ns in write_gate.NAMESPACES:
        os.environ[f"MCP_ENABLE_WRITES_{ns.upper()}"] = "true"
    from app import config as cfg
    fresh = cfg.Settings.from_env()
    import app.tools.keycloak_write as kw

    class Collector:
        def __init__(self):
            self.names = set()

        def tool(self, **kw_):
            def deco(fn):
                self.names.add(fn.__name__)
                return fn
            return deco

    import unittest.mock as mock
    with mock.patch.object(cfg, "settings", fresh):
        c = Collector()
        kw.register_write_tools(c)
    unknown = write_gate.IDEMPOTENT_TOOLS - c.names
    assert unknown == set(), unknown


def test_route_ships_disabled_and_unasserted():
    """The Route authenticates nothing; it must not be on by default."""
    import re
    from pathlib import Path

    text = (Path(__file__).resolve().parents[1]
            / "helm/keycloak-mcp-server/values.yaml").read_text()
    block = re.split(r"\n(?=\S)", text[text.index("route:"):])[0]
    assert re.search(r"^\s{2}enabled:\s*false", block, re.M), block
    assert re.search(r"^\s{2}authenticatedByProxy:\s*false", block, re.M), block
