"""MCP schema and protocol surface. Requires fastmcp; skipped when absent."""

from __future__ import annotations

import asyncio

import pytest

pytest.importorskip("fastmcp")

EXPECTED_TOOLS = {
    "list_servers",
    "get_nginx_info",
    "get_nginx_status",
    "get_nginx_config",
    "test_nginx_config",
    "list_virtual_hosts",
    "get_recent_logs",
    "summarize_errors",
    "inspect_tls_certificate",
    "check_upstream_connectivity",
    "collect_diagnostic_snapshot",
}

# Any of these appearing as a tool would mean the read-only posture was lost.
FORBIDDEN_SUBSTRINGS = (
    "write", "set_", "update", "delete", "create", "reload", "restart", "start",
    "stop", "signal", "exec", "shell", "run_command", "upload", "install",
    "chmod", "chown", "sudo",
)


def tools():
    """{name: Tool} for the real, fully-registered server."""
    from app.main import mcp

    return {tool.name: tool for tool in asyncio.run(mcp.list_tools())}


def test_every_expected_tool_is_registered():
    assert set(tools()) == EXPECTED_TOOLS


def test_no_mutating_tool_exists():
    for name in tools():
        for forbidden in FORBIDDEN_SUBSTRINGS:
            assert forbidden not in name.lower(), f"{name} looks like a write tool"


def test_every_tool_has_a_description():
    for name, tool in tools().items():
        description = tool.description or ""
        assert len(description) > 120, f"{name} needs a usable description"


def test_server_scoped_tools_take_server_id_as_a_string():
    for name, tool in tools().items():
        if name == "list_servers":
            continue
        schema = tool.parameters
        properties = schema.get("properties", {})
        assert "server_id" in properties, f"{name} must take server_id"
        assert properties["server_id"].get("type") == "string"
        assert "server_id" in schema.get("required", []), f"{name}: server_id must be required"


def test_no_tool_accepts_a_host_credential_or_command():
    banned = {"hostname", "host", "username", "user", "password", "key", "command",
              "cmd", "shell", "script", "path", "file", "sudo"}
    for name, tool in tools().items():
        for parameter in tool.parameters.get("properties", {}):
            assert parameter not in banned, f"{name} exposes parameter {parameter!r}"


def test_selector_parameters_are_identifiers_not_paths():
    """`config_file` and `cert_path` are validated against discovery, not free paths."""
    registered = tools()
    config_properties = registered["get_nginx_config"].parameters["properties"]
    assert set(config_properties) >= {"server_id", "vhost_id", "config_file"}
    cert_properties = registered["inspect_tls_certificate"].parameters["properties"]
    assert set(cert_properties) >= {"server_id", "cert_id", "cert_path"}


def test_annotations_mark_reads_as_read_only():
    registered = tools()
    for name, tool in registered.items():
        annotations = tool.annotations
        if annotations is None:
            pytest.skip("this FastMCP build does not expose annotations")
        read_only = getattr(annotations, "readOnlyHint", None)
        if read_only is None and isinstance(annotations, dict):
            read_only = annotations.get("readOnlyHint")
        expected = name != "check_upstream_connectivity"
        assert read_only is expected, f"{name}: readOnlyHint should be {expected}"


def test_server_instructions_document_the_envelope_once():
    from app.main import _INSTRUCTIONS

    for field in ("server_id", "observations", "limitations", "truncated", "redacted",
                  "errors", "total"):
        assert field in _INSTRUCTIONS
    assert "PolicyRejected" in _INSTRUCTIONS
    assert "CouldNotDetermine" in _INSTRUCTIONS


def test_instructions_state_the_read_only_caveats():
    from app.main import _INSTRUCTIONS

    assert "nginx -t" in _INSTRUCTIONS and "nginx -T" in _INSTRUCTIONS
    assert "send real packets" in _INSTRUCTIONS or "third system" in _INSTRUCTIONS


def test_no_per_tool_output_schema_duplication():
    """The envelope is documented once in instructions, not typed per tool.

    FastMCP emits a permissive `{"type":"object","additionalProperties":true}`
    for a `-> dict` tool, which costs almost nothing and tells a client nothing.
    What must NOT appear is the envelope enumerated field-by-field on all eleven
    tools — measured on winfra, that duplication cost +92% catalogue tokens.
    """
    for name, tool in tools().items():
        schema = tool.output_schema or {}
        properties = schema.get("properties") or {}
        assert not properties, (
            f"{name} advertises a typed output schema ({sorted(properties)}). "
            "Document the envelope once in the server instructions instead."
        )


def test_protocol_round_trip_lists_tools():
    """Exercise the real MCP protocol over an in-memory transport."""
    from fastmcp import Client

    from app.main import mcp

    async def go():
        async with Client(mcp) as client:
            listed = await client.list_tools()
            return {tool.name for tool in listed}

    assert asyncio.run(go()) == EXPECTED_TOOLS


def test_protocol_round_trip_calls_list_servers():
    from fastmcp import Client

    from app.main import mcp

    async def go():
        async with Client(mcp) as client:
            return await client.call_tool("list_servers", {})

    result = asyncio.run(go())
    payload = result.structured_content or result.data
    assert "operation" in str(payload)
