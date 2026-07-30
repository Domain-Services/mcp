"""MCP logging utility (spec 2025-11-25, server/utilities/logging).

Sends `notifications/message` to the client so whoever is driving a tool sees
progress and failures, instead of them landing only in the pod's stderr where
they cannot see them. FastMCP declares the `logging` capability and honours the
client's `logging/setLevel`; this module adds the two things the spec asks of
*us*:

- **"Log messages MUST NOT contain credentials or secrets."** Every payload goes
  through the same redactor as the audit trail, so a token or password cannot
  reach the client even if a caller passes one in. We also log metadata
  (operation names, counts, branches) rather than result bodies, which keeps
  user data — the spec's PII concern — out of the stream entirely.
- **"Servers SHOULD rate limit log messages."** A token bucket drops bursts
  rather than flooding the client, and says once that it did. Only chatter
  (``debug``/``info``) is throttled: ``notice`` and above always go out, because
  a burst of reads must never be able to starve the report of a failed push.

Logging must never break a tool: every failure here is swallowed.
"""

from __future__ import annotations

import logging
import time

from app.core.audit import _sanitize_details

logger = logging.getLogger(__name__)

# RFC 5424 severities, as listed in the MCP spec.
LEVELS = ("debug", "info", "notice", "warning", "error", "critical", "alert", "emergency")

# Severities that are never dropped: significant events and failures.
_ALWAYS = frozenset({"notice", "warning", "error", "critical", "alert", "emergency"})

# Token bucket for debug/info: sustained _RATE msgs/sec, bursts up to _BURST.
_RATE = 10.0
_BURST = 20.0
_tokens = _BURST
_last = time.monotonic()
_dropped = 0


def _allow() -> bool:
    """Consume a token. False when the bucket is empty (message is dropped)."""
    global _tokens, _last, _dropped
    now = time.monotonic()
    _tokens = min(_BURST, _tokens + (now - _last) * _RATE)
    _last = now
    if _tokens < 1:
        _dropped += 1
        return False
    _tokens -= 1
    return True


async def notify(ctx, message: str, level: str = "info", **data) -> None:
    """Send one `notifications/message` to the client. Never raises.

    Args:
        ctx: FastMCP Context, or None when the tool runs outside a request
            (tests, the catalog sweep) — then this is a no-op.
        message: Human-readable summary. Keep it free of identifiers you would
            not want in a client transcript.
        level: One of ``LEVELS``.
        **data: Structured context, redacted before it leaves the process.
    """
    if ctx is None:
        return
    if level not in LEVELS:
        level = "info"
    if level not in _ALWAYS and not _allow():
        return
    try:
        global _dropped
        if _dropped:
            data = {**data, "suppressed_messages": _dropped}
            _dropped = 0
        await ctx.log(
            message,
            level=level,
            logger_name="keycloak-mcp",          # consistent logger name, per spec
            extra=_sanitize_details(data) if data else None,
        )
    except Exception as exc:                      # noqa: BLE001
        # A client that cannot receive logs is not a reason to fail the tool.
        logger.debug("MCP log notification failed: %s", exc)
