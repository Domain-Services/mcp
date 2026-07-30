"""MCP logging utility (spec 2025-11-25): redaction, levels, rate limiting."""


import asyncio

from app.core import mcp_log


def test_mcp_log_levels_match_the_spec():
    """RFC 5424 severities, exactly as listed in MCP 2025-11-25."""
    assert mcp_log.LEVELS == ("debug", "info", "notice", "warning", "error",
                      "critical", "alert", "emergency")


def test_mcp_log_redacts_secrets_before_they_reach_the_client():
    """Spec: log messages MUST NOT contain credentials or secrets."""
    sent = []

    class FakeCtx:
        async def log(self, message, level=None, logger_name=None, extra=None):
            sent.append({"message": message, "level": level,
                         "logger": logger_name, "extra": extra})

    asyncio.run(mcp_log.notify(FakeCtx(), "pushed", level="notice",
                               branch="keycloak/client/x",
                               token="ghp_realtoken", client_secret="s3cr3t",
                               nested={"password": "hunter2"}))
    assert len(sent) == 1
    extra = sent[0]["extra"]
    assert extra["branch"] == "keycloak/client/x"
    assert extra["token"] == "***"
    assert extra["client_secret"] == "***"
    assert extra["nested"]["password"] == "***"
    assert "ghp_realtoken" not in str(sent) and "hunter2" not in str(sent)
    assert sent[0]["logger"] == "keycloak-mcp"


def test_mcp_log_is_a_noop_without_a_context():
    """Tools also run outside a request (tests, the catalog sweep)."""
    from app.core import mcp_log
    asyncio.run(mcp_log.notify(None, "no client here"))  # must not raise


def test_mcp_log_never_breaks_the_tool():
    class BrokenCtx:
        async def log(self, *a, **k):
            raise RuntimeError("client went away")

    asyncio.run(mcp_log.notify(BrokenCtx(), "still fine"))  # must not raise


def test_mcp_log_rate_limits_bursts():
    """Spec: servers SHOULD rate limit log messages."""
    sent = []

    class FakeCtx:
        async def log(self, message, level=None, logger_name=None, extra=None):
            sent.append(extra)

    mcp_log._tokens, mcp_log._dropped = mcp_log._BURST, 0
    ctx = FakeCtx()

    async def burst():
        for i in range(200):
            await mcp_log.notify(ctx, f"msg {i}")
    asyncio.run(burst())

    assert len(sent) < 200, "burst was not rate limited"
    assert len(sent) >= int(mcp_log._BURST) - 1
    mcp_log._tokens, mcp_log._dropped = mcp_log._BURST, 0


def test_mcp_log_never_starves_significant_events():
    """A burst of debug chatter must not drop a later failure report."""
    sent = []

    class FakeCtx:
        async def log(self, message, level=None, logger_name=None, extra=None):
            sent.append((level, message))

    mcp_log._tokens, mcp_log._dropped = mcp_log._BURST, 0
    ctx = FakeCtx()

    async def burst_then_fail():
        for i in range(500):
            await mcp_log.notify(ctx, f"chatter {i}", level="debug")
        await mcp_log.notify(ctx, "push failed", level="error")
        await mcp_log.notify(ctx, "pull request opened", level="notice")
    asyncio.run(burst_then_fail())

    assert ("error", "push failed") in sent
    assert ("notice", "pull request opened") in sent
    assert sum(1 for lvl, _ in sent if lvl == "debug") < 500
    mcp_log._tokens, mcp_log._dropped = mcp_log._BURST, 0
