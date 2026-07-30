"""MCP tools registration."""

from app.core.write_gate import register_gate_tools

from .keycloak_read import register_read_tools
from .keycloak_write import register_write_tools
from .terraform import register_terraform_tools


def register_all_tools(mcp):
    """Register read tools, the Terraform PR path, and any open write gates."""
    register_read_tools(mcp)
    register_terraform_tools(mcp)
    # Always on: reports what the write gates would expose, even when closed.
    register_gate_tools(mcp)
    # Self-gating: each write tool registers only if its namespace is enabled.
    register_write_tools(mcp)
