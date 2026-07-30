"""MCP Tools registration."""

from app.remoting import register_gate_tools

from .ad_domain import register_ad_domain_tools, register_ad_domain_write_tools
from .dfs_domain import register_dfs_domain_tools, register_dfs_domain_write_tools
from .dhcp_domain import register_dhcp_domain_tools, register_dhcp_domain_write_tools
from .dns_domain import register_dns_domain_tools, register_dns_domain_write_tools
from .endpoint_domain import (
    register_endpoint_domain_tools,
    register_endpoint_domain_write_tools,
)
from .files import register_file_tools
from .git import register_git_tools
from .gpo_domain import register_gpo_domain_tools, register_gpo_domain_write_tools
from .settings import register_setting_tools
from .sync import register_sync_tools
from .workflow import register_workflow_tools


def register_all_tools(mcp):
    """Register all MCP tools."""
    register_sync_tools(mcp)
    register_file_tools(mcp)
    register_setting_tools(mcp)
    register_git_tools(mcp)
    register_workflow_tools(mcp)

    # Live-domain namespaces (PSRP). Write tools self-gate: they are only
    # registered when MCP_ENABLE_WRITES + the per-namespace flag are on.
    register_gate_tools(mcp)
    register_gpo_domain_tools(mcp)
    register_gpo_domain_write_tools(mcp)
    register_dhcp_domain_tools(mcp)
    register_dhcp_domain_write_tools(mcp)
    register_dns_domain_tools(mcp)
    register_dns_domain_write_tools(mcp)
    register_dfs_domain_tools(mcp)
    register_dfs_domain_write_tools(mcp)
    register_ad_domain_tools(mcp)
    register_ad_domain_write_tools(mcp)
    register_endpoint_domain_tools(mcp)
    register_endpoint_domain_write_tools(mcp)
