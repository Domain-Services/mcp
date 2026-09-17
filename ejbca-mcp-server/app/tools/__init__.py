"""MCP tools registration.

Read-only server: there is exactly one tool module and it registers no
mutating operation. If a write path is ever added it belongs behind an env
gate and an audit log, as in the other servers in this monorepo.
"""

from .ejbca_read import register_read_tools


def register_all_tools(mcp):
    register_read_tools(mcp)
