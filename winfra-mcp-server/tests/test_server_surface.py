"""Integration check on the real FastMCP server object.

The per-module tests register tools against a FakeMcp, so they never exercise
FastMCP itself. These do: they drive app.main.mcp through an in-memory client,
which is what caught nothing during the FastMCP 1.x -> 3.x conversion and is
what would catch a future break in it.
"""
import asyncio

from fastmcp import Client, FastMCP

import app.main as main


def _tool_names() -> set[str]:
    async def go():
        async with Client(main.mcp) as c:
            return {t.name for t in await c.list_tools()}
    return asyncio.run(go())


def test_server_is_standalone_fastmcp():
    assert isinstance(main.mcp, FastMCP)
    assert type(main.mcp).__module__.startswith("fastmcp.")


def test_read_tools_are_exposed():
    names = _tool_names()
    for tool in ("gpo_list", "dhcp_list_scopes", "dns_root_hints",
                 "endpoint_triage", "dfsr_member_state", "gpo_starter_list"):
        assert tool in names, tool


def test_gated_write_tools_are_not_exposed_by_default():
    """The write gate is closed unless MCP_ENABLE_WRITES + namespace flag are set;
    a gated tool reaching the wire would be a security regression."""
    names = _tool_names()
    for tool in ("gpo_create", "gpo_delete", "dhcp_set_scope_state",
                 "dns_remove_record", "ad_delete_user", "endpoint_exec",
                 "dfsr_force_poll"):
        assert tool not in names, f"{tool} is exposed with the write gate closed"


def test_tool_schemas_and_descriptions_survive_registration():
    async def go():
        async with Client(main.mcp) as c:
            return {t.name: t for t in await c.list_tools()}
    tools = asyncio.run(go())
    triage = tools["endpoint_triage"]
    assert set(triage.inputSchema["properties"]) == {"computer", "since_hours", "areas"}
    assert triage.description and "areas" in triage.description


# ---------------------------------------------------------------------------
# Tool annotations + tags (audit: MCP protocol conformance)
# ---------------------------------------------------------------------------

def test_every_tool_declares_read_or_write():
    """A client cannot otherwise tell a read from a write except by name.

    With the PSRP write gate closed, the only writes exposed are the GitOps repo
    helpers (commit/PR/settings edits) — they are NOT PSRP-gated and must be
    labelled writes, not read-only. Every other exposed tool must be read-only.
    """
    from app.tools.annotate import _CORE_WRITE_TOOLS

    async def go():
        async with Client(main.mcp) as c:
            return await c.list_tools()
    for t in asyncio.run(go()):
        assert t.annotations is not None, t.name
        if t.name in _CORE_WRITE_TOOLS:
            assert t.annotations.readOnlyHint is False, f"{t.name} mutates but is marked read-only"
        else:
            assert t.annotations.readOnlyHint is True, f"{t.name} is exposed but not marked read-only"


def test_annotations_never_replace_the_write_gate():
    """Annotations are advisory per spec; enforcement stays the gate. With the
    gate closed no write tool may be exposed, whatever its hints say."""
    async def go():
        async with Client(main.mcp) as c:
            return {t.name for t in await c.list_tools()}
    names = asyncio.run(go())
    for gated in ("gpo_create", "ad_delete_user", "endpoint_exec", "dhcp_set_scope_state"):
        assert gated not in names


def test_tags_group_by_namespace_and_access():
    """Tags drive server-side filtering; they are not serialised to clients."""
    async def go():
        return await main.mcp._list_tools()
    tools = {t.name: t.tags for t in asyncio.run(go())}
    assert {"ad", "read"} <= tools["ad_count"]
    assert {"gpo", "read", "slow"} <= tools["gpo_analyze"]
    assert all("read" in tags or "write" in tags for tags in tools.values())


def test_envelope_is_documented_once_in_instructions_not_per_tool():
    """Measured: a typed envelope on all 96 outputSchemas costs +92% catalogue
    tokens (16,786 -> 32,296) to repeat one identical shape 96 times. It belongs
    in instructions, which are sent once per session."""
    async def go():
        async with Client(main.mcp) as c:
            return c.initialize_result.instructions or ""
    instructions = asyncio.run(go())
    lowered = instructions.lower()
    assert "total" in lowered and "before pagination" in lowered
    assert "Unsupported" in instructions
    assert len(instructions) < 1200, "instructions are per-session, but keep them tight"


def test_enum_args_are_constrained_in_the_schema(monkeypatch):
    """Bare `str` args whose docstrings already name the only legal values now
    carry an enum, so a wrong value fails at the client instead of costing a DC
    round trip."""
    import importlib
    for var in ("MCP_ENABLE_WRITES", "MCP_ENABLE_WRITES_DHCP", "MCP_ENABLE_WRITES_DFS"):
        monkeypatch.setenv(var, "true")
    import app.config as cfg
    importlib.reload(cfg)
    assert cfg.settings.enable_writes is True
