"""list_servers — the catalogue of configured targets."""

from __future__ import annotations

from app.core.audit import audited_tool
from app.core.envelope import envelope
from app.inventory import InventoryError, get_inventory
from app.tools.registry import expose


def register_server_tools(mcp) -> None:
    @mcp.tool
    @expose("list_servers")
    def list_servers() -> dict:
        """List the NGINX hosts this server is configured to troubleshoot.

        Returns each host's `server_id` — the only way to address a target in
        every other tool — with its description, service name, approved log
        source ids, approved upstream ids and which probe types each upstream
        permits.

        Connection details are deliberately not returned: no hostname, no
        username, no credential reference. A client never needs them, and this
        tool would otherwise publish the SSH endpoint of every NGINX host in
        the estate.

        Call this first. Every other tool rejects a `server_id` that is not
        listed here with a `NotFound` error.
        """
        with audited_tool("list_servers", None):
            try:
                inventory = get_inventory()
            except InventoryError as exc:
                return envelope(
                    None,
                    server_id=None,
                    operation="list_servers",
                    errors=[{"server_id": None, "code": "PolicyRejected",
                             "message": f"Inventory is invalid: {exc}"}],
                )
            servers = [entry.public_metadata() for entry in inventory.servers.values()]
            return envelope(
                servers,
                server_id=[entry["server_id"] for entry in servers],
                operation="list_servers",
                total=len(servers),
                observations=(
                    [f"{len(servers)} target(s) configured."]
                    if servers
                    else ["No targets are configured. Set NGINX_MCP_INVENTORY to a valid "
                          "inventory file; every server-scoped tool will fail until then."]
                ),
                limitations=inventory.warnings,
            )
