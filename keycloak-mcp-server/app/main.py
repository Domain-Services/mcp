"""Main application entry point."""

import logging
import os

from fastmcp import FastMCP

from app import config
from app.core import audit_event
from app.core.logsetup import setup_logging
from app.tools import register_all_tools

setup_logging()

logger = logging.getLogger(__name__)

mcp = FastMCP(config.settings.server_name)
register_all_tools(mcp)


def run():
    """Run the MCP server."""
    config.settings.log_summary()

    from app.core.write_gate import log_gate_summary
    log_gate_summary()

    audit_event(
        action="server_startup",
        status="success",
        details={
            "server": config.settings.server_name,
            "environment": config.settings.environment,
            "keycloak_url": config.settings.keycloak_url,
            "tf_repo": config.settings.repo_url,
            "enable_writes": config.settings.enable_writes,
            "config_warnings": config.settings._warnings,
        },
    )

    # MCP_TRANSPORT=stdio (default) | http | streamable-http | sse.
    transport = os.environ.get("MCP_TRANSPORT", "stdio").strip().lower()
    logger.info(f"Starting {config.settings.server_name} (transport={transport})")
    if transport == "stdio":
        mcp.run(show_banner=False)
    else:
        mcp.run(
            transport=transport,
            show_banner=False,
            host=os.environ.get("MCP_HTTP_HOST", "0.0.0.0"),
            port=int(os.environ.get("MCP_HTTP_PORT", "8000")),
            # The Helm chart and the Route both address /mcp; honour the same
            # variable rather than relying on the framework default.
            path=os.environ.get("MCP_HTTP_PATH", "/mcp"),
        )
