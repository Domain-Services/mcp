"""Shared plumbing for every tool: resolve, audit, bound, and never leak.

One decorator does four things that must happen identically everywhere:

* resolve ``server_id`` through the inventory (the only way a target is named);
* emit exactly one audit line per call, with duration and outcome;
* convert any failure into the typed envelope instead of a traceback;
* sanitise the message — an unexpected exception returns its type and a short,
  scrubbed summary, never a stack trace or a raw command line.
"""

from __future__ import annotations

import functools
import inspect
import logging

from app.core.audit import AuditStatus, audited_tool
from app.core.envelope import envelope, error_envelope
from app.core.errors import ErrorCode, NginxMcpError
from app.core.logsetup import log_failure
from app.core.redact import redact_structure, redact_text
from app.inventory import InventoryError, ServerEntry, get_inventory

logger = logging.getLogger(__name__)


def guarded(operation: str):
    """Wrap a tool body that takes a resolved ``ServerEntry`` as its first argument."""

    def decorator(fn):
        @functools.wraps(fn)
        def wrapper(server_id: str, **kwargs):
            safe_params = redact_structure({"server_id": server_id, **kwargs})
            try:
                with audited_tool(operation, server_id, safe_params) as ctx:
                    server = get_inventory().get(server_id)
                    result = fn(server, **kwargs)
                    if result.get("errors"):
                        ctx["status"] = AuditStatus.PARTIAL
                        ctx["error_code"] = result["errors"][0].get("code")
                    return result
            except NginxMcpError as exc:
                log_failure(
                    logger, tool=operation, server_id=server_id,
                    code=exc.code.value, message=str(exc),
                )
                return error_envelope(
                    exc, operation=operation, server_id=server_id, params=safe_params
                )
            except InventoryError as exc:
                message = f"Inventory is invalid: {redact_text(str(exc))[0]}"
                log_failure(
                    logger, tool=operation, server_id=server_id,
                    code=ErrorCode.POLICY_REJECTED.value, message=message,
                )
                return error_envelope(
                    NginxMcpError(ErrorCode.POLICY_REJECTED, message, server_id),
                    operation=operation, server_id=server_id, params=safe_params,
                )
            except Exception as exc:
                # Unexpected: log the full detail for the operator, return a
                # short sanitised message to the caller. A traceback in a tool
                # result hands a model absolute paths and command lines.
                logger.exception(
                    "unhandled error in %s", operation,
                    extra={"event": "tool_error", "tool": operation, "server_id": server_id},
                )
                return error_envelope(
                    NginxMcpError(
                        ErrorCode.COULD_NOT_DETERMINE,
                        f"{operation} failed unexpectedly ({type(exc).__name__}). "
                        "The server log has the detail.",
                        server_id,
                    ),
                    operation=operation, server_id=server_id, params=safe_params,
                )

        # functools.wraps sets __wrapped__, and inspect.signature follows it — so
        # FastMCP would otherwise build a schema advertising `server: ServerEntry`,
        # an internal dataclass, as a tool parameter. Replace that first parameter
        # with the `server_id: str` the client actually sends.
        original = inspect.signature(fn)
        parameters = list(original.parameters.values())
        parameters[0] = inspect.Parameter(
            "server_id", inspect.Parameter.POSITIONAL_OR_KEYWORD, annotation=str
        )
        wrapper.__signature__ = original.replace(parameters=parameters)
        wrapper.__annotations__ = {
            **{k: v for k, v in getattr(fn, "__annotations__", {}).items() if k != "server"},
            "server_id": str,
        }
        return wrapper

    return decorator


def redact_for(server: ServerEntry, value):
    """Redact a structure using this server's configured sensitive query params."""
    from app.core.redact import redact_structure_tracked

    return redact_structure_tracked(value, server.sensitive_query_params)


__all__ = ["guarded", "redact_for", "envelope"]
