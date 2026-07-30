"""Pod-log formatting: one line per event, structured fields, no tracebacks."""
import json
import logging

from app.core.logsetup import JsonFormatter


def _emit(**extra):
    rec = logging.LogRecord("app.test", logging.WARNING, __file__, 1,
                            "remote call failed on %s", ("dc1",), None)
    for k, v in extra.items():
        setattr(rec, k, v)
    return json.loads(JsonFormatter().format(rec))


def test_json_line_carries_structured_context():
    out = _emit(event="remote_failure", target="dc1.corp.local", code="Timeout")
    assert out["level"] == "WARNING"
    assert out["event"] == "remote_failure"
    assert out["target"] == "dc1.corp.local"
    assert out["code"] == "Timeout"
    assert out["message"] == "remote call failed on dc1"


def test_exception_becomes_one_line_not_a_traceback():
    try:
        raise ValueError("boom")
    except ValueError:
        import sys
        rec = logging.LogRecord("app.test", logging.ERROR, __file__, 1,
                                "failed", (), sys.exc_info())
    out = json.loads(JsonFormatter().format(rec))
    assert out["error_type"] == "ValueError"
    assert out["error"] == "boom"
    assert "\n" not in JsonFormatter().format(rec)


def test_unserializable_extra_does_not_break_the_log_line():
    out = _emit(weird=object())
    assert isinstance(out["weird"], str)


# ---------------------------------------------------------------------------
# MCP protocol logging bridge (spec: server/utilities/logging)
# ---------------------------------------------------------------------------

def _record(level=logging.WARNING, name="app.remoting.executor", **extra):
    rec = logging.LogRecord(name, level, __file__, 1, "remote call failed on %s",
                            ("dc1.corp.local",), None)
    for k, v in extra.items():
        setattr(rec, k, v)
    return rec


def test_only_our_structured_events_are_forwarded():
    """Never leak uvicorn/pypsrp output or raw exception text to the client."""
    from app.core.logsetup import MCPClientLogHandler
    h = MCPClientLogHandler()
    assert h.payload(_record()) is None                      # no event= -> skipped
    assert h.payload(_record(event="remote_failure")) is not None


def test_free_text_detail_is_never_sent_to_the_client():
    """detail embeds target FQDNs, service accounts and Windows paths; the spec
    says log messages MUST NOT carry internal system details."""
    from app.core.logsetup import MCPClientLogHandler
    body = MCPClientLogHandler().payload(_record(
        event="remote_failure", code="AccessDenied", target="dc1.corp.local",
        detail=r"Access denied for CORP\svc-mcp at C:\ProgramData\secret"))
    assert "detail" not in body["extra"]
    assert "svc-mcp" not in str(body)
    assert "ProgramData" not in str(body)
    assert body["extra"]["code"] == "AccessDenied"


def test_levels_map_to_rfc5424_names():
    from app.core.logsetup import MCPClientLogHandler
    h = MCPClientLogHandler()
    assert h.payload(_record(logging.WARNING, event="e"))["level"] == "warning"
    assert h.payload(_record(logging.ERROR, event="e"))["level"] == "error"
    assert h.payload(_record(logging.CRITICAL, event="e"))["level"] == "critical"


def test_logger_name_is_consistent_and_namespaced():
    from app.core.logsetup import MCPClientLogHandler
    body = MCPClientLogHandler().payload(_record(event="remote_failure"))
    assert body["logger_name"] == "winfra.executor"


def test_burst_is_rate_limited():
    """A fan-out across 49 DCs must not become 49 notifications."""
    from app.core.logsetup import _RATE_LIMIT, MCPClientLogHandler
    h = MCPClientLogHandler()
    allowed = sum(1 for _ in range(49) if h._allowed(1000.0))
    assert allowed == _RATE_LIMIT
    assert h._allowed(1000.0 + 11) is True        # window rolls over


def test_emit_never_raises_outside_a_request_context():
    """No MCP request in flight -> get_context() raises -> must be swallowed."""
    from app.core.logsetup import MCPClientLogHandler
    MCPClientLogHandler().emit(_record(event="remote_failure", code="Timeout"))


def test_third_party_loggers_do_not_keep_their_own_handlers():
    """FastMCP ships a Rich handler and uvicorn installs its own; both write a
    DIFFERENT format to the same stream, which makes the pod log unparseable."""
    import logging as _logging

    from app.core.logsetup import setup_logging
    noisy = _logging.getLogger("fastmcp")
    noisy.addHandler(_logging.StreamHandler())      # simulate their handler
    setup_logging()
    for name in ("fastmcp", "uvicorn", "uvicorn.error", "uvicorn.access", "mcp"):
        lg = _logging.getLogger(name)
        assert lg.handlers == [], f"{name} kept its own handler"
        assert lg.propagate is True, f"{name} does not propagate to ours"
