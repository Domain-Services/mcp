"""JSONL audit logging for every tool invocation.

Read-only does not mean unaudited: a diagnostic account that can dump the
effective nginx config can read every upstream hostname and every configured
header in the estate, so who asked for what matters.

One line per tool call: tool, server_id, sanitized params, duration, status,
error code, and the requesting identity when the transport supplies one.
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path

from app import config
from app.core.redact import redact_structure

logger = logging.getLogger(__name__)


class AuditStatus(str, Enum):
    SUCCESS = "success"
    PARTIAL = "partial"
    ERROR = "error"
    BLOCKED = "blocked"


_correlation_id: ContextVar[str | None] = ContextVar("audit_correlation_id", default=None)
_identity: ContextVar[str | None] = ContextVar("audit_identity", default=None)


def set_correlation_id(cid: str | None = None) -> str:
    cid = cid or str(uuid.uuid4())
    _correlation_id.set(cid)
    return cid


def get_correlation_id() -> str | None:
    return _correlation_id.get()


def set_identity(identity: str | None) -> None:
    """Record the requesting identity when the transport exposes one.

    stdio has no authenticated caller; HTTP deployments set this from the
    authenticated principal (see docs/INSTALL.md).
    """
    _identity.set(identity)


def audit_event(
    action: str,
    status: str | AuditStatus,
    details: dict | None = None,
    correlation_id: str | None = None,
) -> None:
    """Append one audit line. Never raises into the caller."""
    status_str = status.value if isinstance(status, AuditStatus) else str(status)
    cid = correlation_id or get_correlation_id()

    payload: dict = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": action,
        "status": status_str,
        "details": redact_structure(details or {}),
    }
    if cid:
        payload["correlation_id"] = cid
    identity = _identity.get()
    if identity:
        payload["identity"] = identity

    logger.info(
        "audit action=%s status=%s", action, status_str,
        extra={"event": "audit", "action": action, "status": status_str},
    )

    if not config.settings.audit_log_path:
        return
    try:
        path: Path = config.settings.audit_log_path
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, ensure_ascii=False, default=str) + "\n")
    except Exception as exc:  # audit must never break a read tool
        _report_persist_failure(path, exc)
    else:
        _persist_failed.clear()


# An unwritable audit path fails on EVERY tool call. Logged naively that is one
# identical ERROR per call, which buries the events an operator actually needs to
# see — observed running the container with a read-only root filesystem and no
# /data volume. Report it loudly once, then stay quiet until it recovers.
_persist_failed: set[str] = set()


def _report_persist_failure(path, exc: Exception) -> None:
    key = f"{type(exc).__name__}:{path}"
    if key in _persist_failed:
        logger.debug("audit still not persisting to %s: %s", path, exc)
        return
    _persist_failed.add(key)
    logger.error(
        "Audit events are NOT being persisted to %s: %s. Tool calls continue and are "
        "still logged, but the audit trail has a gap until this is fixed — mount a "
        "writable volume there, or set NGINX_MCP_AUDIT_LOG_PATH. This message is not "
        "repeated until persistence recovers.",
        path, exc,
        extra={"event": "audit_persist_failure", "path": str(path)},
    )


@contextmanager
def audited_tool(tool: str, server_id: str | None, params: dict | None = None):
    """Wrap a tool body; emit exactly one audit line with its duration/outcome.

    The body sets ``ctx['status']`` / ``ctx['error_code']`` to override the
    default success/error classification (used for partial results).
    """
    started = time.monotonic()
    ctx: dict = {"status": None, "error_code": None}
    try:
        yield ctx
    except Exception as exc:
        audit_event(
            tool,
            AuditStatus.ERROR,
            {
                "server_id": server_id,
                "params": params or {},
                "duration_ms": round((time.monotonic() - started) * 1000),
                "error_code": getattr(getattr(exc, "code", None), "value", type(exc).__name__),
            },
        )
        raise
    else:
        audit_event(
            tool,
            ctx["status"] or AuditStatus.SUCCESS,
            {
                "server_id": server_id,
                "params": params or {},
                "duration_ms": round((time.monotonic() - started) * 1000),
                "error_code": ctx["error_code"],
            },
        )
