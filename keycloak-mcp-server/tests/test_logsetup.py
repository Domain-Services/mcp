"""Structured logging: the format a log pipeline actually parses."""

import json
import logging

from app.core.logsetup import JsonFormatter, setup_logging


def _record(**extra):
    rec = logging.LogRecord("app.test", logging.INFO, __file__, 10, "hello %s", ("world",), None)
    rec.__dict__.update(extra)
    return rec


def test_json_formatter_emits_one_parsable_object():
    payload = json.loads(JsonFormatter().format(_record()))
    assert payload["level"] == "INFO"
    assert payload["logger"] == "app.test"
    assert payload["message"] == "hello world"
    assert payload["ts"].endswith("+00:00")


def test_extra_fields_are_merged_as_structured_context():
    payload = json.loads(JsonFormatter().format(_record(event="write_gate", count=3)))
    assert payload["event"] == "write_gate"
    assert payload["count"] == 3


def test_unserialisable_extras_degrade_to_strings():
    payload = json.loads(JsonFormatter().format(_record(obj=object())))
    assert isinstance(payload["obj"], str)


def test_exceptions_collapse_to_one_line():
    """A 25-line traceback becomes 25 unrelated entries in a log aggregator."""
    try:
        raise ValueError("boom")
    except ValueError:
        import sys
        rec = _record()
        rec.exc_info = sys.exc_info()
    payload = json.loads(JsonFormatter().format(rec))
    assert payload["error_type"] == "ValueError"
    assert payload["error"] == "boom"
    assert "\n" not in JsonFormatter().format(rec)


def test_setup_logging_writes_to_stderr(monkeypatch):
    """stdout carries JSON-RPC in stdio mode; a log line there corrupts it."""
    import sys
    monkeypatch.setenv("LOG_FORMAT", "json")
    setup_logging()
    handlers = logging.getLogger().handlers
    assert len(handlers) == 1
    assert handlers[0].stream is sys.stderr
    assert isinstance(handlers[0].formatter, JsonFormatter)


def test_setup_logging_quiets_noisy_libraries(monkeypatch):
    monkeypatch.setenv("LOG_FORMAT", "text")
    setup_logging()
    for name in ("uvicorn.access", "httpx", "httpcore"):
        assert logging.getLogger(name).level == logging.WARNING
