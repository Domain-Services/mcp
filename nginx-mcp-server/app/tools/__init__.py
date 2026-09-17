"""MCP tool registration.

Eleven tools, all read-only. There is deliberately no write namespace, no env
gate that would create one, and no GitOps path: this server's entire purpose is
to look at an NGINX host it must not change.
"""

from app.tools.logs import register_log_tools
from app.tools.nginx import register_nginx_tools
from app.tools.servers import register_server_tools
from app.tools.snapshot import register_snapshot_tools
from app.tools.tls import register_tls_tools
from app.tools.upstream import register_upstream_tools


def register_all_tools(mcp) -> None:
    register_server_tools(mcp)
    register_nginx_tools(mcp)
    register_log_tools(mcp)
    register_tls_tools(mcp)
    register_upstream_tools(mcp)
    # Registered last: it calls the others through app.tools.registry.
    register_snapshot_tools(mcp)
