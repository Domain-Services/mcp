"""Write gate: gated registration, dry-run planning, and audit for write tools.

When a namespace gate is closed its write tools are never registered with the
MCP server — clients cannot see or call them. ``list_write_capabilities``
reports the current gate state and the full catalog.
"""

from __future__ import annotations

import functools
import logging

from app import config
from app.core import audit_event
from app.remoting.errors import ErrorCode, RemotingError
from app.remoting.executor import envelope, run_cmdlet

logger = logging.getLogger(__name__)

NAMESPACES = ("gpo", "dhcp", "dns", "dfs", "ad", "endpoint")

# namespace -> [{"tool": name, "destructive": bool}]  (populated at import time,
# even for tools whose gate is closed — so capabilities can report them)
WRITE_CATALOG: dict[str, list[dict]] = {ns: [] for ns in NAMESPACES}


def writes_enabled(namespace: str) -> bool:
    s = config.settings
    return s.enable_writes and getattr(s, f"enable_writes_{namespace}", False)


# Tools withheld because their namespace gate is closed; summarised once at
# startup by log_gate_summary() rather than logged per tool.
_GATED_TOOLS: dict[str, list[str]] = {}


def log_gate_summary() -> None:
    """Emit one line per namespace describing what the write gate withheld."""
    if not _GATED_TOOLS:
        logger.info("write gate: no write tools withheld", extra={"event": "write_gate"})
        return
    for namespace, tools in sorted(_GATED_TOOLS.items()):
        logger.info(
            "write gate CLOSED for %s: %d write tool(s) not exposed",
            namespace, len(tools),
            extra={"event": "write_gate", "namespace": namespace,
                   "withheld": len(tools), "enable_with": f"MCP_ENABLE_WRITES + MCP_ENABLE_WRITES_{namespace.upper()}"},
        )


def write_tool(mcp, namespace: str, destructive_target: str | None = None):
    """Decorator: register a write tool only when its gate is open.

    The tool function must accept ``dry_run: bool = True`` and, when
    *destructive_target* is set, a ``confirm: str`` argument that must exactly
    match the value of the *destructive_target* argument (name/GUID) before a
    non-dry-run execution is allowed.

    Every call — dry-run, executed, or blocked-by-confirm — emits an audit event.
    """
    if namespace not in NAMESPACES:
        raise ValueError(f"Unknown write namespace: {namespace}")

    def decorator(fn):
        WRITE_CATALOG[namespace].append(
            {"tool": fn.__name__, "destructive": destructive_target is not None}
        )
        if not writes_enabled(namespace):
            # ponytail: one line per namespace at startup, not one per tool —
            # 48 near-identical INFO lines buried every real startup message.
            _GATED_TOOLS.setdefault(namespace, []).append(fn.__name__)
            return fn  # gate closed: invisible to MCP clients

        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            dry_run = kwargs.get("dry_run", True)
            # endpoint tools target a "computer" rather than a management "server";
            # record it so remote-exec is always attributable in the audit log.
            target_server = (
                kwargs.get("server") or kwargs.get("target_server") or kwargs.get("computer")
            )
            base_details = {
                "tool": fn.__name__,
                "namespace": namespace,
                "args": kwargs,  # audit_event redacts sensitive keys
                "target_server": target_server,
                "dry_run": dry_run,
            }
            if destructive_target and not dry_run:
                expected = kwargs.get(destructive_target)
                if not expected or kwargs.get("confirm") != expected:
                    audit_event(f"write_{fn.__name__}", "blocked",
                                {**base_details, "outcome": "confirm_mismatch"})
                    return envelope(
                        data=None,
                        target_server=target_server,
                        errors=[{
                            "server": target_server,
                            "code": ErrorCode.UNSUPPORTED.value,
                            "message": (
                                f"Destructive operation requires confirm == {destructive_target!r} "
                                f"value ({expected!r})"
                            ),
                        }],
                    )
            try:
                result = fn(*args, **kwargs)
            except RemotingError as exc:
                # A remoting failure is data, not a protocol fault: return the same
                # typed error envelope the read tools do, so the client sees
                # errors[] instead of an opaque tool-layer exception bubbling up.
                audit_event(f"write_{fn.__name__}", "error",
                            {**base_details, "outcome": "remoting_error"})
                return envelope(data=None, target_server=target_server,
                                errors=[exc.to_dict()])
            except Exception:
                audit_event(f"write_{fn.__name__}", "error", {**base_details, "outcome": "exception"})
                raise
            # The tool resolves defaults (DFS_DEFAULT_SERVER, AD default DC) inside
            # fn, so the caller's raw `server` arg is often empty; the resolved host
            # comes back in the envelope. Audit the host actually written to, not "".
            resolved = target_server
            if isinstance(result, dict) and result.get("target_server"):
                resolved = result["target_server"]
            audit_event(f"write_{fn.__name__}", "success",
                        {**base_details, "target_server": resolved,
                         "outcome": "dry_run" if dry_run else "executed"})
            return result

        mcp.tool()(wrapper)
        return fn

    return decorator


def plan_or_run(server: str, cmdlet: str, params: dict, dry_run: bool, json_depth: int = 4) -> dict:
    """Shared write-tool body: dry-run returns the exact planned invocation."""
    if dry_run:
        return envelope(
            data={"dry_run": True, "cmdlet": cmdlet, "parameters": params},
            target_server=server,
        )
    data = run_cmdlet(server, cmdlet, params, json_depth=json_depth)
    return envelope(data={"dry_run": False, "cmdlet": cmdlet, "result": data}, target_server=server)


def register_gate_tools(mcp):
    """Register the always-on capability-reporting read tool."""

    @mcp.tool()
    def list_write_capabilities() -> dict:
        """Report which write namespaces are enabled and the full write-tool catalog.

        Returns:
            Envelope whose data maps each namespace to its enabled state and
            the write tools that are (or would be) available.
        """
        data = {
            "global_enabled": config.settings.enable_writes,
            "namespaces": {
                ns: {"enabled": writes_enabled(ns), "tools": WRITE_CATALOG[ns]}
                for ns in NAMESPACES
            },
        }
        return envelope(data=data, target_server=None)
