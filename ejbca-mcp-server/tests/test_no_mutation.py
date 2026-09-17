"""The read-only guarantee, asserted rather than asserted-in-prose.

The EJBCA REST API this server speaks to also offers enrolment, revocation and
key generation on the *same* resources it reads from. The barrier between them
is this test.
"""

import asyncio
from pathlib import Path

import pytest

from app.main import mcp

EXPECTED_TOOLS = {
    "get_backend_info", "list_cas", "get_ca_details", "search_certificates",
    "get_certificate_details", "get_certificate_status",
    "list_expiring_certificates",
}

# Paths in the EJBCA REST API that change state. None may appear in the code.
MUTATING_PATHS = ("pkcs10enroll", "enrollkeystore", "certificaterequest",
                  "/revoke", "finalize", "createcrl", "importcrl", "ca_management",
                  "endentity")


@pytest.fixture(scope="module")
def tools():
    return {t.name: t for t in asyncio.run(mcp.list_tools())}


def test_exactly_the_read_tools_are_registered(tools):
    assert set(tools) == EXPECTED_TOOLS


def test_every_tool_is_annotated_read_only(tools):
    for name, tool in tools.items():
        assert tool.annotations.readOnlyHint is True, name
        assert tool.annotations.destructiveHint is False, name


def test_no_tool_describes_a_mutation(tools):
    for name, tool in tools.items():
        lowered = (tool.description or "").lower()
        for verb in ("revoke ", "enroll", "renew", "delete", "create a certificate"):
            assert verb not in lowered.replace("revoked", ""), f"{name}: {verb}"


def test_no_mutating_endpoint_appears_in_the_source():
    source = "\n".join(p.read_text() for p in Path("app").rglob("*.py"))
    for path in MUTATING_PATHS:
        assert path not in source, f"mutating EJBCA path referenced: {path}"


def test_client_refuses_mutating_methods():
    """Defence in depth: even a future bug cannot PUT or DELETE."""
    import inspect

    from app.services.ejbca_client import EjbcaClient
    source = inspect.getsource(EjbcaClient.request)
    assert '{"GET", "POST"}' in source
