"""The one response envelope, shared by every tool.

Documented ONCE in the server ``instructions=`` string (app/main.py), not as a
per-tool ``outputSchema`` — measured on winfra, a typed envelope repeated on
every tool cost +92% catalogue tokens to describe one shape many times.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from app import config
from app.core.errors import ErrorCode, NginxMcpError


def envelope(
    data: Any,
    *,
    server_id: str | list[str] | None,
    operation: str,
    params: dict | None = None,
    observations: list[str] | None = None,
    evidence: list[dict] | None = None,
    exit_status: int | None = None,
    errors: list[dict] | None = None,
    total: int | None = None,
    truncated: bool = False,
    redacted: bool = False,
    limitations: list[str] | None = None,
) -> dict:
    """Build the common envelope.

    ``total`` is the count BEFORE pagination. Without it a caller counting
    ``len(data)`` reports the page size as the population size.

    ``observations`` are facts collected from the host. ``limitations`` say what
    the result does NOT establish. They are separate fields on purpose: a tool
    here never returns a root cause, only what it saw and what that cannot rule
    out.
    """
    out: dict[str, Any] = {
        "server_id": server_id,
        "operation": operation,
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "params": params or {},
        "data": data,
        "observations": observations or [],
        "evidence": evidence or [],
        "truncated": truncated,
        "redacted": redacted,
        "errors": errors or [],
        "limitations": limitations or [],
    }
    if total is not None:
        out["total"] = total
    if exit_status is not None:
        out["exit_status"] = exit_status
    return _cap_response(out)


def error_envelope(
    exc: NginxMcpError,
    *,
    operation: str,
    server_id: str | None = None,
    params: dict | None = None,
) -> dict:
    """Envelope for a failure that produced no data at all."""
    exc.server_id = exc.server_id or server_id
    return envelope(
        None,
        server_id=exc.server_id,
        operation=operation,
        params=params,
        errors=[exc.to_dict()],
    )


def err(code: ErrorCode, message: str, server_id: str | None = None) -> dict:
    """A single entry for the ``errors`` list, for partial results."""
    return {"server_id": server_id, "code": code.value, "message": message}


def paginate(items: list, limit: int | None = None, offset: int = 0) -> tuple[list, bool, int]:
    """Apply offset/limit. Returns (page, truncated, total_before_pagination)."""
    total = len(items)
    ceiling = config.settings.max_log_lines
    limit = ceiling if limit is None else max(1, min(int(limit), ceiling))
    offset = max(0, int(offset))
    page = items[offset : offset + limit]
    return page, offset + limit < total, total


def _cap_response(out: dict) -> dict:
    """Last-resort ceiling on a single tool result.

    Bounds are enforced during collection (bytes/lines/time at the source); this
    only catches the case where a host returns a pathologically wide structure
    anyway. When it fires it says so in ``limitations`` rather than silently
    handing back a shortened answer.
    """
    cap = config.settings.max_response_bytes
    try:
        size = len(json.dumps(out, ensure_ascii=False, default=str).encode("utf-8"))
    except (TypeError, ValueError):
        return out
    if size <= cap:
        return out

    out["truncated"] = True
    out["limitations"] = list(out.get("limitations") or []) + [
        f"Response exceeded {cap} bytes ({size}); payload dropped. Re-run with a "
        "smaller limit / narrower filter."
    ]
    out["data"] = None
    out["evidence"] = []
    return out
