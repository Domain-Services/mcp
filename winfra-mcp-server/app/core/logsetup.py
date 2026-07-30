"""Log configuration tuned for container/pod monitoring.

Two problems this solves, both observed in real pod logs:

1. Multi-line, colour-coded tracebacks. A single failed remote call produced a
   ~25-line Rich traceback, which log aggregators split into 25 unrelated
   entries and which greps for "ERROR" miss entirely.
2. No signal for handled failures. Errors returned inside a tool's ``errors``
   envelope never reached the log at all, so a pod could be failing every call
   while its log looked clean.

LOG_FORMAT=json (default in the container image) emits one JSON object per line
with stable field names, so Loki/EFK can filter on `level`, `event`, `code` and
`target` without regex-parsing a message string. LOG_FORMAT=text keeps the
human-readable form for local runs.
"""

from __future__ import annotations

import json
import logging
import os
import sys
from datetime import datetime, timezone

# Fields already carried by LogRecord; anything else the caller attached via
# `extra=` is treated as structured context and merged into the JSON line.
# uvicorn attaches `color_message` (an ANSI-escaped duplicate of the message) to
# every record; rendering it leaks escape codes into the log line.
_SKIP_EXTRAS = frozenset({"color_message"})

_STD = frozenset(
    ["args", "asctime", "created", "exc_info", "exc_text", "filename", "funcName", "levelname", "levelno", "lineno", "module", "msecs", "message", "msg", "name", "pathname", "process", "processName", "relativeCreated", "stack_info", "thread", "threadName", "taskName"]
)


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for key, value in record.__dict__.items():
            if key not in _STD and key not in _SKIP_EXTRAS and not key.startswith("_"):
                try:
                    json.dumps(value)
                    payload[key] = value
                except (TypeError, ValueError):
                    payload[key] = str(value)
        if record.exc_info:
            # One line, not a 25-line Rich traceback: type + message is what a
            # monitor needs; the full trace stays available at DEBUG.
            exc_type, exc_value, _ = record.exc_info
            payload["error_type"] = getattr(exc_type, "__name__", str(exc_type))
            payload["error"] = str(exc_value)
        return json.dumps(payload, ensure_ascii=False)


class TextFormatter(logging.Formatter):
    """Human-readable line, with the structured context appended.

    Plain "%(message)s" would drop `target`/`code`/`namespace`, which are the
    fields you actually filter on when a DC starts failing — so they are
    appended compactly rather than lost.
    """

    def format(self, record: logging.LogRecord) -> str:
        line = super().format(record)
        extras = " ".join(
            f"{k}={v}" for k, v in record.__dict__.items()
            if k not in _STD and k not in _SKIP_EXTRAS
            and not k.startswith("_") and v not in (None, "")
        )
        return f"{line} [{extras}]" if extras else line


def setup_logging() -> None:
    """Configure root logging from LOG_FORMAT / LOG_LEVEL."""
    fmt = os.environ.get("LOG_FORMAT", "text").strip().lower()
    level = os.environ.get("LOG_LEVEL", "INFO").strip().upper()

    handler = logging.StreamHandler(sys.stderr)
    if fmt == "json":
        handler.setFormatter(JsonFormatter())
    else:
        handler.setFormatter(TextFormatter("%(asctime)s %(levelname)-7s %(name)s %(message)s"))

    root = logging.getLogger()
    for existing in list(root.handlers):
        root.removeHandler(existing)
    root.addHandler(handler)
    root.setLevel(getattr(logging, level, logging.INFO))

    # ponytail: uvicorn access logs duplicate what the MCP layer already records
    # and drown real events at one line per request. Warnings and above only.
    for noisy in ("uvicorn.access", "httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    # FastMCP installs a Rich handler and uvicorn installs its own; both write a
    # DIFFERENT format to the same stream, so a pod log ends up part JSON, part
    # "INFO:     Started server process", part multi-line Rich box — and no log
    # aggregator can parse that. Strip their handlers and make them propagate
    # through ours so every line has one shape.
    for owned in ("fastmcp", "uvicorn", "uvicorn.error", "uvicorn.access", "mcp"):
        lg = logging.getLogger(owned)
        lg.handlers.clear()
        lg.propagate = True

    # Mirror structured events to the MCP client (notifications/message). Off
    # with MCP_CLIENT_LOGGING=false if a client is noisy about them.
    if os.environ.get("MCP_CLIENT_LOGGING", "true").strip().lower() not in {"0", "false", "no"}:
        root.addHandler(MCPClientLogHandler())


def log_remote_failure(logger: logging.Logger, *, tool: str, target: str | None,
                       code: str, message: str) -> None:
    """One compact WARNING per handled remote failure.

    Handled failures are returned to the caller in the envelope's ``errors``
    list; without this they were invisible to monitoring.
    """
    logger.warning(
        "remote call failed: %s on %s (%s)", tool, target or "-", code,
        extra={"event": "remote_failure", "tool": tool,
               "target": target or "", "code": code, "detail": message[:300]},
    )


# ---------------------------------------------------------------------------
# MCP protocol logging (spec: server/utilities/logging)
# ---------------------------------------------------------------------------
# The server already declares the `logging` capability (FastMCP does it
# automatically), so a client may call logging/setLevel and expect
# notifications/message. This bridges our existing structured log records to
# that channel WITHOUT touching any of the ~96 tool signatures.
#
# Deliberately conservative, because the spec says log messages MUST NOT carry
# credentials, PII or internal system details that could aid attacks:
#   * only records we tagged with `event=` are forwarded (never uvicorn/pypsrp
#     output, never a raw exception string),
#   * the free-text `detail` field is dropped — it routinely embeds the target
#     FQDN, the service account and Windows paths,
#   * remaining fields go through the audit sanitizer,
#   * output is rate limited; a burst of 49 fan-out failures must not become 49
#     notifications.

_MCP_LEVELS = {
    logging.DEBUG: "debug",
    logging.INFO: "info",
    logging.WARNING: "warning",
    logging.ERROR: "error",
    logging.CRITICAL: "critical",
}

# Fields safe to expose to a client: operational, non-identifying.
_SAFE_FIELDS = ("event", "code", "namespace", "withheld", "tool", "enable_with")

_RATE_LIMIT = 20          # messages ...
_RATE_WINDOW = 10.0       # ... per this many seconds


class MCPClientLogHandler(logging.Handler):
    """Forward structured operational events to the MCP client per the spec."""

    def __init__(self, level=logging.WARNING):
        super().__init__(level)
        self._times: list[float] = []

    def _allowed(self, now: float) -> bool:
        self._times = [t for t in self._times if now - t < _RATE_WINDOW]
        if len(self._times) >= _RATE_LIMIT:
            return False
        self._times.append(now)
        return True

    def payload(self, record: logging.LogRecord) -> dict | None:
        """Build the client-safe notification body, or None to skip."""
        event = getattr(record, "event", None)
        if not event:
            return None                      # not one of ours -> never forwarded
        data = {f: getattr(record, f) for f in _SAFE_FIELDS if hasattr(record, f)}
        # `target` is a hostname: useful, but scrub anything the sanitizer flags.
        if hasattr(record, "target"):
            data["target"] = record.target
        from app.core.audit import _sanitize_details
        return {
            "message": f"{event}: {data.get('code') or data.get('namespace') or 'see data'}",
            "level": _MCP_LEVELS.get(record.levelno, "warning"),
            "logger_name": f"winfra.{record.name.split('.')[-1]}",
            "extra": _sanitize_details(data),
        }

    def emit(self, record: logging.LogRecord) -> None:
        # Logging must never break a tool call: every failure here is swallowed.
        try:
            import time
            body = self.payload(record)
            if body is None or not self._allowed(time.monotonic()):
                return
            _send_to_client(body)
        except Exception:       # noqa: BLE001 - see above
            pass


def _send_to_client(body: dict) -> None:
    """Deliver one notifications/message, from either a loop or worker thread."""
    from fastmcp.server.dependencies import get_context
    ctx = get_context()          # raises when outside a request -> caller swallows
    coro = ctx.log(body["message"], level=body["level"],
                   logger_name=body["logger_name"], extra=body["extra"])
    import asyncio
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        # Sync tools run in an anyio worker thread. Hop to the loop only long
        # enough to SCHEDULE the send, never to await it: anyio.from_thread.run
        # would block this worker thread until the notification is delivered, so
        # a stalled client transport would hang the tool call that logged — and
        # this fires on every WARNING+, including routine remote-PSRP failures.
        import anyio.from_thread
        try:
            anyio.from_thread.run_sync(lambda: asyncio.get_running_loop().create_task(coro))
        except Exception:       # noqa: BLE001 - delivery is best-effort
            coro.close()
        return
    loop.create_task(coro)
