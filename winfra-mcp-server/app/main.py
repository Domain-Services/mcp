"""Main application entry point."""

import logging
import os

from fastmcp import FastMCP

from app import config
from app.core import audit_event
from app.core.logsetup import setup_logging
from app.tools import register_all_tools

# Structured logging for pod monitoring: LOG_FORMAT=json|text, LOG_LEVEL=INFO.
setup_logging()

logger = logging.getLogger(__name__)

# Initialize FastMCP server. FastMCP 3 dropped host/port from the constructor —
# they are transport kwargs on run() instead, so they stay env-driven below and
# the container image still needs no code change.
# The response envelope is IDENTICAL for all 96 tools, so documenting it per tool
# via outputSchema is the wrong place: measured, a typed envelope on every tool
# costs +92% catalogue tokens (16,786 -> 32,296) to repeat one shape 96 times.
# Server instructions are sent once per session instead.
_ENVELOPE_DOC = """Most tools — every live-domain read/write (ad_/dns_/dhcp_/gpo_/
dfs_/endpoint_) — return the same envelope:
  data          payload (shape varies by tool); null when the call failed
  total         row count BEFORE pagination — use this for "how many", never len(data)
  truncated     true when a page was cut; page with limit/offset
  errors        [{server, code, message}]; code is one of NotFound, AccessDenied,
                Timeout, Unsupported, RemotingFailure
  target_server host(s) queried;  collected_at  ISO timestamp

The GitOps helpers that manage the policy repo (gpo_commit_changes,
gpo_create_pull_request, gpo_submit_change_request, gpo_add_setting/update/delete,
gpo_create_file/feature_branch, gpo_sync_repo, gpo_get_file/list_files) instead
return a plain status string, not this envelope.

An empty list is often the ANSWER, not a failure (no DHCP bindings = cannot serve;
no failed logons = auditing off). `Unsupported` naming a Windows feature means a
PowerShell module is missing on the target, not a missing object."""

mcp = FastMCP(config.settings.server_name, instructions=_ENVELOPE_DOC)

# Register all tools
register_all_tools(mcp)

# Annotate + tag the whole catalogue in one place (readOnlyHint/destructiveHint
# for clients, tags for server-side filtering).
import asyncio as _asyncio  # noqa: E402
import concurrent.futures as _futures  # noqa: E402

from app.tools.annotate import apply_annotations_and_tags  # noqa: E402


def _run_sync(coro):
    """Run *coro* whether or not this module is imported inside a live loop.

    A bare asyncio.run() here breaks any async caller that imports app.main
    (the audit harness does exactly that) with "cannot be called from a running
    event loop".
    """
    try:
        _asyncio.get_running_loop()
    except RuntimeError:
        return _asyncio.run(coro)
    with _futures.ThreadPoolExecutor(1) as pool:
        return pool.submit(_asyncio.run, coro).result()


_annotation_counts = _run_sync(apply_annotations_and_tags(mcp))


def run():
    """Run the MCP server."""
    # Log configuration summary and validation warnings
    config.settings.log_summary()

    if config.settings.repo_url:
        logger.info(f"GPO Repository configured: {config.settings.repo_url}")
    else:
        logger.warning("GPO Repository not configured (set GPO_REPO_URL to enable)")

    # One line per namespace for withheld write tools, instead of ~48 INFO lines.
    from app.remoting.gate import log_gate_summary
    log_gate_summary()

    # Emit startup audit event with governance state
    audit_event(
        action="server_startup",
        status="success",
        details={
            "server": config.settings.server_name,
            "environment": config.settings.environment,
            "enforce_backend_boundary": config.settings.enforce_backend_boundary,
            "allow_direct_git_writes": config.settings.allow_direct_git_writes,
            "protected_branches": list(config.settings.protected_branches),
            "config_warnings": config.settings._warnings,
        },
    )

    # MCP_TRANSPORT=stdio (default) | http | streamable-http | sse. Containers set
    # streamable-http (still accepted in FastMCP 3 as an alias of http);
    # local/opencode use the stdio default.
    transport = os.environ.get("MCP_TRANSPORT", "stdio").strip().lower()
    logger.info(f"Starting {config.settings.server_name} (transport={transport})")
    if transport == "stdio":
        # show_banner=False: stdio speaks JSON-RPC on this process's stdio, and a
        # decorative banner has no business anywhere near that stream.
        mcp.run(show_banner=False)
    else:
        mcp.run(
            transport=transport,
            show_banner=False,
            host=os.environ.get("MCP_HTTP_HOST", "0.0.0.0"),
            port=int(os.environ.get("MCP_HTTP_PORT", "8000")),
            # The chart renders MCP_HTTP_PATH from values.server.path; wire it
            # through so setting server.path actually changes the served route
            # instead of silently having no effect.
            path=os.environ.get("MCP_HTTP_PATH", "/mcp"),
            # uvicorn otherwise installs its own handlers and writes
            # "INFO:     Started server process" in a second format, so the pod
            # log becomes part JSON / part plain text and no aggregator can
            # parse it. log_config=None leaves our handler as the only one.
            uvicorn_config={"log_config": None},
        )
