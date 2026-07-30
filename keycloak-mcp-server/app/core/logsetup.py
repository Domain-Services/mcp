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
            if key not in _STD and not key.startswith("_"):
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


def setup_logging() -> None:
    """Configure root logging from LOG_FORMAT / LOG_LEVEL."""
    fmt = os.environ.get("LOG_FORMAT", "text").strip().lower()
    level = os.environ.get("LOG_LEVEL", "INFO").strip().upper()

    handler = logging.StreamHandler(sys.stderr)
    if fmt == "json":
        handler.setFormatter(JsonFormatter())
    else:
        handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)-7s %(name)s %(message)s")
        )

    root = logging.getLogger()
    for existing in list(root.handlers):
        root.removeHandler(existing)
    root.addHandler(handler)
    root.setLevel(getattr(logging, level, logging.INFO))

    # ponytail: uvicorn access logs duplicate what the MCP layer already records
    # and drown real events at one line per request. Warnings and above only.
    for noisy in ("uvicorn.access", "httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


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
