"""Per-host capability discovery and effective-config retrieval.

Hosts differ: Debian puts nginx at ``/usr/sbin/nginx`` and Alpine at
``/usr/sbin/nginx`` but without systemd; ``ss`` exists on modern distributions
and ``netstat`` on older ones; ``journalctl`` exists only under systemd. A
missing capability produces an explicit ``Unsupported`` result naming what is
missing. It never produces invented data, and it never triggers an attempt to
install or chmod anything — see README, "Never weaken the target to make a
diagnostic succeed".
"""

from __future__ import annotations

import logging
import threading
import time

from app.core.errors import ErrorCode, NginxMcpError
from app.inventory import ServerEntry
from app.services import nginx_parse, ops
from app.services.nginx_parse import ParsedConfig

logger = logging.getLogger(__name__)

# Capability probing costs one round trip and the answer changes when a package
# is installed — rare. Short TTL so a fixed host is picked up within a session.
_CAPABILITY_TTL = 120.0
_cache: dict[str, tuple[float, dict]] = {}
_lock = threading.Lock()


def capabilities(server: ServerEntry, refresh: bool = False) -> dict:
    """What this host can actually do, discovered rather than assumed."""
    now = time.monotonic()
    with _lock:
        cached = _cache.get(server.id)
        if cached and not refresh and now - cached[0] < _CAPABILITY_TTL:
            return cached[1]

    result = ops.run_op(server, "capabilities")
    binaries: dict[str, bool] = {}
    info: dict = {"os": None, "kernel": None, "init": None}
    for line in result.stdout.splitlines():
        if line.startswith("bin:"):
            name, _, value = line[4:].partition("=")
            binaries[name] = value == "yes"
        elif line.startswith("uname:"):
            info["kernel"] = line[6:].strip()
        elif line.startswith("os:"):
            info["os"] = line[3:].strip()
        elif line.startswith("init:"):
            info["init"] = line[5:].strip()

    discovered = {
        "binaries": binaries,
        "platform": info,
        # What each tool needs, so a caller can see *why* something is unavailable
        # instead of getting a bare failure later.
        "tools": {
            "get_nginx_info": binaries.get("nginx", False),
            "get_nginx_status": bool(binaries.get("ps")) and (
                bool(binaries.get("ss")) or bool(binaries.get("netstat"))
            ),
            "get_nginx_config": binaries.get("nginx", False),
            "test_nginx_config": binaries.get("nginx", False),
            "get_recent_logs_file": binaries.get("tail", False),
            "get_recent_logs_journal": binaries.get("journalctl", False),
            "inspect_tls_certificate": binaries.get("openssl", False),
            "probe_dns": binaries.get("getent", False),
            "probe_tcp": bool(binaries.get("bash")) and bool(binaries.get("timeout")),
            "probe_tls": bool(binaries.get("openssl")) and bool(binaries.get("timeout")),
            "probe_http": binaries.get("curl", False),
        },
        "service_manager_detected": info["init"],
        "privilege_mode": server.nginx.privilege,
        "transport_mode": server.ssh.mode,
    }
    with _lock:
        _cache[server.id] = (now, discovered)
    return discovered


def require(server: ServerEntry, capability: str, what: str) -> None:
    """Raise ``Unsupported`` naming the missing binary, rather than failing opaquely."""
    caps = capabilities(server)
    if not caps["tools"].get(capability, False):
        missing = [name for name, present in caps["binaries"].items() if not present]
        raise NginxMcpError(
            ErrorCode.UNSUPPORTED,
            f"{what} is unavailable on {server.id}: required tooling is missing "
            f"(absent binaries: {missing or 'unknown'}). Nothing was installed or changed.",
            server.id,
        )


def effective_config(server: ServerEntry) -> tuple[ParsedConfig, int, list[str]]:
    """Run ``nginx -T`` and parse it. Returns (parsed, exit_status, notes).

    ``nginx -T`` is a diagnostic, not a no-op: it parses the whole configuration,
    which opens every included file and every referenced certificate, and can
    create paths nginx would otherwise create at reload (an ``access_log`` target,
    for instance). It does not reload or restart the service.
    """
    require(server, "get_nginx_config", "Reading the effective configuration")
    result = ops.run_op(server, "nginx_dump_config", timeout=server.limits.command_timeout)
    notes: list[str] = []
    if result.truncated:
        notes.append(
            f"The configuration dump hit the {server.limits.max_output_bytes}-byte output "
            "ceiling and was cut; parsing is incomplete."
        )
    if result.exit_status != 0:
        failure = ops.classify_failure(result, server, "nginx -T")
        if failure is not None and not result.stdout.strip():
            raise failure
        notes.append(
            f"nginx -T exited {result.exit_status}; the dump may be partial. "
            "Call test_nginx_config for the validation detail."
        )
    parsed = nginx_parse.parse_dump(result.stdout)
    if result.truncated:
        parsed.parse_errors.append("output truncated at the byte ceiling")
    return parsed, result.exit_status, notes


def clear_cache() -> None:
    with _lock:
        _cache.clear()
