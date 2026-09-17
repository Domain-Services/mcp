"""Fixtures for the live AWS integration run.

These talk to a real EC2 instance over real SSH. They are marked `integration`
and excluded from the default pytest run (see pyproject `addopts`).

The MCP server is started as a SEPARATE PROCESS and driven over stdio by a real
MCP client, so the acceptance criterion — "the MCP client called the implemented
server and its SSH-backed tools executed on the EC2 target" — is met by the
transport actually under test, not by importing the tool functions.
"""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("fastmcp")

REPO_ROOT = Path(__file__).resolve().parents[2]


def _require(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        pytest.skip(f"{name} is not set — source lab/.generated/lab.env first")
    return value


@pytest.fixture(scope="session")
def lab() -> dict:
    """Facts about the running lab, from lab/bootstrap.sh."""
    if os.environ.get("NGINX_MCP_INTEGRATION") != "1":
        pytest.skip("NGINX_MCP_INTEGRATION=1 is required to run live tests")
    return {
        "server_id": os.environ.get("NGINX_MCP_LAB_SERVER_ID", "lab-nginx"),
        "instance_id": _require("NGINX_MCP_LAB_INSTANCE_ID"),
        "region": _require("NGINX_MCP_LAB_REGION"),
        "public_ip": _require("NGINX_MCP_LAB_PUBLIC_IP"),
        "private_ip": _require("NGINX_MCP_LAB_PRIVATE_IP"),
        "inventory": _require("NGINX_MCP_INVENTORY"),
        "known_hosts": _require("NGINX_MCP_KNOWN_HOSTS"),
        "bootstrap_key": _require("NGINX_MCP_LAB_BOOTSTRAP_KEY"),
    }


@pytest.fixture(scope="session")
def client(lab):
    """A real MCP client speaking stdio to a separate server process."""
    import anyio
    from fastmcp import Client
    from fastmcp.client.transports import StdioTransport

    transport = StdioTransport(
        command=sys.executable,
        args=[str(REPO_ROOT / "server.py")],
        env={
            **os.environ,
            "MCP_TRANSPORT": "stdio",
            "LOG_LEVEL": "WARNING",
            "PYTHONPATH": str(REPO_ROOT),
        },
    )

    class SyncClient:
        """Small sync wrapper: these tests read better without async noise."""

        def __init__(self):
            self._transport = transport

        def _run(self, coro_factory):
            async def go():
                async with Client(self._transport) as c:
                    return await coro_factory(c)

            return anyio.run(go)

        def list_tools(self):
            return self._run(lambda c: c.list_tools())

        def call(self, name: str, arguments: dict | None = None) -> dict:
            result = self._run(lambda c: c.call_tool(name, arguments or {}))
            payload = result.structured_content
            if payload is None:
                payload = json.loads(result.content[0].text)
            # FastMCP wraps a bare dict return under "result" in some versions.
            if set(payload) == {"result"}:
                payload = payload["result"]
            return payload

    return SyncClient()


@pytest.fixture(scope="session")
def ssh(lab):
    """Independent SSH access as the bootstrap account, for baselines.

    Deliberately NOT the diagnostic account and not the MCP's code path: a
    baseline collected through the thing under test proves nothing.
    """

    def run(command: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [
                "ssh", "-i", lab["bootstrap_key"],
                "-o", "StrictHostKeyChecking=accept-new",
                "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
                f"ubuntu@{lab['public_ip']}", command,
            ],
            capture_output=True, text=True, timeout=60,
        )

    return run


@pytest.fixture(scope="session")
def diag_ssh(lab):
    """SSH as the diagnostic account, to prove the forced command holds."""
    key = str(Path(lab["inventory"]).parent / "mcp_diag_key")

    def run(command: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [
                "ssh", "-i", key,
                "-o", "StrictHostKeyChecking=accept-new",
                "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
                f"nginx-diag@{lab['public_ip']}", command,
            ],
            capture_output=True, text=True, timeout=60,
        )

    return run


@pytest.fixture(scope="session")
def state_before(ssh):
    """Snapshot the target so the no-change assertions have a baseline."""
    return _capture_state(ssh)


def _capture_state(ssh) -> dict:
    result = ssh(
        "sudo sha256sum /etc/nginx/nginx.conf /etc/nginx/conf.d/lab-fixtures.conf "
        "&& systemctl show nginx --property=ActiveState,MainPID,ExecMainStartTimestamp "
        "&& sudo stat -c '%n %U %G %a' /etc/nginx/nginx.conf /etc/nginx/ssl/lab.key"
    )
    return {"raw": result.stdout, "exit": result.returncode}


@pytest.fixture(scope="session")
def capture_state(ssh):
    return lambda: _capture_state(ssh)


def shlex_join(parts) -> str:
    return " ".join(shlex.quote(p) for p in parts)
