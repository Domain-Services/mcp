"""Log configuration tuned for container/pod monitoring.

LOG_FORMAT=json (default in the container image) emits one JSON object per line
with stable field names, so Loki/EFK can filter on `level`, `event`, `code` and
`server_id` without regex-parsing a message string. LOG_FORMAT=text keeps the
human-readable form for local runs.

Everything written through this module passes the record message and any
``extra=`` values through ``app.core.redact`` first: raw nginx config and raw
log lines reach the logger on failure paths, and those carry the very secrets
the tool layer redacts out of results.
"""

from __future__ import annotations

import json
import logging
import os
import sys
from datetime import datetime, timezone

from app.core.redact import redact_text

_STD = frozenset(
    [
        "args", "asctime", "created", "exc_info", "exc_text", "filename", "funcName",
        "levelname", "levelno", "lineno", "module", "msecs", "message", "msg", "name",
        "pathname", "process", "processName", "relativeCreated", "stack_info", "thread",
        "threadName", "taskName",
    ]
)


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_text(record.getMessage())[0],
        }
        for key, value in record.__dict__.items():
            if key in _STD or key.startswith("_"):
                continue
            if isinstance(value, str):
                value = redact_text(value)[0]
            try:
                json.dumps(value)
                payload[key] = value
            except (TypeError, ValueError):
                payload[key] = str(value)
        if record.exc_info:
            # One line, not a 25-line traceback: type + message is what a monitor
            # needs; the full trace stays available at DEBUG.
            exc_type, exc_value, _ = record.exc_info
            payload["error_type"] = getattr(exc_type, "__name__", str(exc_type))
            payload["error"] = redact_text(str(exc_value))[0]
        return json.dumps(payload, ensure_ascii=False)


class RedactingFormatter(logging.Formatter):
    """Text formatter that redacts the rendered message."""

    def format(self, record: logging.LogRecord) -> str:
        return redact_text(super().format(record))[0]


def setup_logging() -> None:
    """Configure root logging from LOG_FORMAT / LOG_LEVEL."""
    fmt = os.environ.get("LOG_FORMAT", "text").strip().lower()
    level = os.environ.get("LOG_LEVEL", "INFO").strip().upper()

    # stderr, never stdout: stdio transport speaks JSON-RPC on stdout and a log
    # line there corrupts the protocol stream.
    handler = logging.StreamHandler(sys.stderr)
    if fmt == "json":
        handler.setFormatter(JsonFormatter())
    else:
        handler.setFormatter(
            RedactingFormatter("%(asctime)s %(levelname)-7s %(name)s %(message)s")
        )

    root = logging.getLogger()
    for existing in list(root.handlers):
        root.removeHandler(existing)
    root.addHandler(handler)
    root.setLevel(getattr(logging, level, logging.INFO))

    for noisy in ("uvicorn.access", "httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    # paramiko logs full transport negotiation at INFO, including banners.
    logging.getLogger("paramiko").setLevel(logging.WARNING)


def log_failure(
    logger: logging.Logger, *, tool: str, server_id: str | None, code: str, message: str
) -> None:
    """One compact WARNING per handled failure.

    Handled failures are returned to the caller inside the envelope's ``errors``
    list; without this they would be invisible to monitoring.
    """
    logger.warning(
        "tool call failed: %s on %s (%s)",
        tool,
        server_id or "-",
        code,
        extra={
            "event": "tool_failure",
            "tool": tool,
            "server_id": server_id or "",
            "code": code,
            "detail": message[:300],
        },
    )
