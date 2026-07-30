"""Write gate: gated registration, dry-run planning, confirmation and audit.

Same shape as ``winfra-mcp-server``'s ``app/remoting/gate.py``, for the same
reason: when a namespace's gate is closed its write tools are **never registered
with the MCP server**, so a client cannot see or call them. Refusing at call
time would still put a destructive tool in front of the model; not registering
it does not.

Three deliberate acts stand between a model and a mutation:

1. the operator sets ``MCP_ENABLE_WRITES`` **and** ``MCP_ENABLE_WRITES_<NS>``;
2. the caller passes ``dry_run=false`` (the default returns the planned request
   and changes nothing);
3. the caller passes ``confirm=true`` — and for destructive operations,
   ``confirm_target`` must equal the identifier of the thing being destroyed.

Every call — planned, executed, or blocked — is audited.
"""

from __future__ import annotations

import functools
import inspect
import logging

from mcp.types import ToolAnnotations

from app import config
from app.core.audit import AuditStatus, audit_event
from app.core.envelope import PLAIN_RESULT, WRITE_RESULT

logger = logging.getLogger(__name__)

# Single source of truth lives in config, which everything imports anyway.
NAMESPACES = config.WRITE_NAMESPACES

# namespace -> [{"tool": name, "destructive": bool}], populated at import time
# even for closed gates, so capabilities can report what *would* be available.
WRITE_CATALOG: dict[str, list[dict]] = {ns: [] for ns in NAMESPACES}

# Tools withheld because their gate is closed; summarised once at startup.
_GATED: dict[str, list[str]] = {}

# idempotentHint decides whether a client retries a failed call, so it is set
# per tool rather than uniformly. "Idempotent" here is the spec's meaning:
# repeating the call with the same arguments has no *additional* effect.
#
# Deletes qualify (the second call finds it already gone) as do logouts, lock
# clears and role/group removals. Creates do not — a retry makes a duplicate or
# a 409. regenerate_client_secret emphatically does not: every call mints a
# different secret, so a retry is not a repeat, it is a second rotation.
IDEMPOTENT_TOOLS = frozenset({
    # PUT-shaped updates: same body, same resulting state.
    "update_realm", "update_user", "set_user_enabled", "update_client",
    "update_identity_provider", "update_required_action", "add_user_to_group",
    "add_client_default_scope",
    # Deletions: repeating finds it already gone.
    "delete_realm", "delete_user", "delete_group", "delete_client",
    "delete_realm_role", "delete_identity_provider", "delete_authentication_flow",
    "delete_authz_resource", "delete_user_session",
    # Removals and revocations: converge on the same state.
    "remove_user_realm_roles", "remove_user_from_group", "logout_user_sessions",
    "logout_all_realm_sessions", "clear_user_brute_force",
    # Setting a password to a known value is convergent.
    "reset_user_password",
    # Role-mapping adds are no-ops when the mapping already exists.
    "add_user_realm_roles", "add_group_realm_roles", "add_realm_role_composites",
    # Read-shaped POST.
    "export_realm",
})


def writes_enabled(namespace: str) -> bool:
    s = config.settings
    return s.enable_writes and getattr(s, f"enable_writes_{namespace}", False)


def log_gate_summary() -> None:
    """One line per namespace describing what the write gate withheld."""
    if not _GATED:
        logger.info("write gate: no write tools withheld", extra={"event": "write_gate"})
        return
    for namespace, tools in sorted(_GATED.items()):
        logger.info(
            "write gate CLOSED for %s: %d write tool(s) not exposed",
            namespace, len(tools),
            extra={"event": "write_gate", "namespace": namespace, "withheld": len(tools),
                   "enable_with": f"MCP_ENABLE_WRITES + MCP_ENABLE_WRITES_{namespace.upper()}"},
        )


def write_tool(mcp, namespace: str, destructive_target: str | None = None):
    """Register a write tool only when its namespace gate is open.

    The wrapped function must accept ``dry_run: bool = True`` and ``confirm:
    bool = False``. When *destructive_target* names one of its arguments, the
    caller must also pass ``confirm_target`` equal to that argument's value.

    The function receives ``dry_run``; returning a plan when it is true is the
    function's own job, because only it knows the request it would make.
    """
    if namespace not in NAMESPACES:
        raise ValueError(f"Unknown write namespace: {namespace}")

    def decorator(fn):
        destructive = destructive_target is not None
        WRITE_CATALOG[namespace].append(
            {"tool": fn.__name__, "destructive": destructive}
        )
        if not writes_enabled(namespace):
            _GATED.setdefault(namespace, []).append(fn.__name__)
            return fn  # gate closed: invisible to MCP clients

        @functools.wraps(fn)
        async def wrapper(*args, **kwargs):
            dry_run = kwargs.get("dry_run", True)
            confirm = kwargs.get("confirm", False)
            # ctx is a live FastMCP object, not data: including it made every
            # audit record fail to serialise, losing the trail entirely.
            safe_args = {k: v for k, v in kwargs.items() if k != "ctx"}
            details = {"tool": fn.__name__, "namespace": namespace,
                       "args": safe_args, "dry_run": dry_run}

            if not dry_run and not confirm:
                audit_event(f"write_{fn.__name__}", AuditStatus.BLOCKED,
                            {**details, "outcome": "confirm_missing"})
                return {"success": False, "error": (
                    f"{fn.__name__} would change live Keycloak. Pass confirm=true to "
                    "execute it, or leave dry_run=true to see the planned request.")}

            if destructive_target and not dry_run:
                expected = kwargs.get(destructive_target)
                if not expected or kwargs.get("confirm_target") != expected:
                    audit_event(f"write_{fn.__name__}", AuditStatus.BLOCKED,
                                {**details, "outcome": "confirm_target_mismatch"})
                    return {"success": False, "error": (
                        f"Destructive operation requires confirm_target == "
                        f"{destructive_target!r} value ({expected!r}). Nothing was changed.")}

            try:
                result = fn(*args, **kwargs)
                if inspect.isawaitable(result):
                    result = await result
            except Exception as exc:  # noqa: BLE001 - audited then re-raised
                audit_event(f"write_{fn.__name__}", AuditStatus.ERROR,
                            {**details, "outcome": "exception", "detail": str(exc)[:300]})
                return {"success": False, "error": str(exc)}

            audit_event(f"write_{fn.__name__}", AuditStatus.SUCCESS,
                        {**details, "outcome": "dry_run" if dry_run else "executed"})
            return result

        # Omitted annotations default to destructiveHint=true and
        # openWorldHint=true, so a host would treat every one of these as
        # potentially destructive and internet-reaching. Say what is true.
        mcp.tool(
            annotations=ToolAnnotations(
                readOnlyHint=False,
                destructiveHint=destructive,
                idempotentHint=fn.__name__ in IDEMPOTENT_TOOLS,
                openWorldHint=False,          # one Keycloak, named in config
            ),
            tags={"write", f"ns:{namespace}"} | ({"destructive"} if destructive else set()),
            output_schema=WRITE_RESULT,
        )(wrapper)
        return fn

    return decorator


def register_gate_tools(mcp):
    """Register the always-on capability report."""

    @mcp.tool(
        annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=False),
        tags={"read", "meta"},
        output_schema=PLAIN_RESULT,
    )
    def list_write_capabilities() -> dict:
        """Report which write namespaces are enabled, and the full write catalog.

        Always available, whether or not any gate is open, so an operator can
        see what this server *could* do before turning anything on.
        """
        return {"success": True, "data": {
            "global_enabled": config.settings.enable_writes,
            "note": ("Writes bypass the Terraform/GitOps boundary. For resources Terraform "
                     "owns, propose a pull request instead — a direct write is reverted by "
                     "the next apply."),
            "namespaces": {
                ns: {"enabled": writes_enabled(ns),
                     "enable_with": f"MCP_ENABLE_WRITES + MCP_ENABLE_WRITES_{ns.upper()}",
                     "tools": WRITE_CATALOG[ns]}
                for ns in NAMESPACES
            },
        }}
