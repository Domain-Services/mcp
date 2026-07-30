"""DHCP live-domain tools (PSRP against the DhcpServer PowerShell module).

Read tools are genuinely side-effect free: per-call failures are captured in
the envelope's ``errors`` list rather than raising, so a single unreachable
server never fails the whole call. Write tools are registered only when the
`dhcp` write gate is open (see ``app.remoting.gate``) and always support
``dry_run`` via ``plan_or_run``.

Target server semantics: every tool's ``server`` argument overrides the PSRP
connection target (``config.settings.default_server`` otherwise), per the
frozen contract. DHCP cmdlets run locally on that connection target, so no
``-ComputerName`` parameter is added.
"""

from __future__ import annotations

from typing import Literal

from app import config
from app.remoting import (
    RemotingError,
    allow_cmdlets,
    as_list,
    envelope,
    fan_out,
    paginate,
    plan_or_run,
    register_script,
    run_cmdlet,
    run_script,
    write_tool,
)

allow_cmdlets(
    {
        "Get-DhcpServerInDC",
        "Get-DhcpServerv4Scope",
        "Get-DhcpServerv4ScopeStatistics",
        "Get-DhcpServerv4Lease",
        "Get-DhcpServerv4Reservation",
        "Get-DhcpServerv4OptionValue",
        "Get-DhcpServerv4Policy",
        "Get-DhcpServerv4Superscope",
        "Get-DhcpServerv4Failover",
        "Get-DhcpServerv4ExclusionRange",
        "Get-DhcpServerv4Binding",
        "Get-DhcpServerSetting",
        "Add-DhcpServerv4Reservation",
        "Remove-DhcpServerv4Reservation",
        "Set-DhcpServerv4Scope",
        "Add-DhcpServerv4Scope",
        "Set-DhcpServerv4OptionValue",
        "Remove-DhcpServerv4Lease",
        "Invoke-DhcpServerv4FailoverReplication",
    }
)

# Composite health script: service state + statistics + failover, one round trip.
# Get-Service is not a whitelisted run_cmdlet cmdlet, but script bodies are fixed
# repo-owned text (per contract), so the run_cmdlet whitelist does not apply here.
# Statistics/Failover are CIM objects. Script bodies bypass run_cmdlet's
# Select-Object -ExcludeProperty Cim*, so assigning them raw shipped the whole
# metadata tree: measured 7,829 B, of which Statistics alone was 7,637 B.
# Project the fields an operator actually reads.
_HEALTH_SCRIPT = """
param()
$svc = Get-Service -Name dhcpserver -ErrorAction SilentlyContinue
$st = Get-DhcpServerv4Statistics -ErrorAction SilentlyContinue
$failover = @(Get-DhcpServerv4Failover -ErrorAction SilentlyContinue | ForEach-Object {
    [pscustomobject]@{
        name           = $_.Name
        partnerServer  = $_.PartnerServer
        mode           = [string]$_.Mode
        state          = [string]$_.State
        scopeCount     = @($_.ScopeId).Count
    }
})
[PSCustomObject]@{
    ServiceStatus = if ($svc) { $svc.Status.ToString() } else { $null }
    Statistics    = if ($st) { [pscustomobject]@{
        totalScopes        = $st.TotalScopes
        scopesWithDelay    = $st.ScopesWithDelayConfigured
        totalAddresses     = $st.TotalAddresses
        addressesInUse     = $st.AddressesInUse
        addressesAvailable = $st.AddressesAvailable
        percentageInUse    = if ($st.PercentageInUse) { [math]::Round($st.PercentageInUse, 1) } else { 0 }
        discovers          = $st.Discovers
        offers             = $st.Offers
        acks               = $st.Acks
        naks               = $st.Naks
        declines           = $st.Declines
        serverStartTime    = if ($st.ServerStartTime) { $st.ServerStartTime.ToString('o') } else { $null }
    } } else { $null }
    Failover      = $failover
} | ConvertTo-Json -Depth 4 -Compress
"""
# Scopes joined to their statistics in ONE round-trip per server: the statistics
# cmdlet returns no scope Name, so "how many free IPs in <site>" is unanswerable
# without this join.
_SCOPES_WITH_STATS_SCRIPT = """
$stats = @{}
foreach ($st in @(Get-DhcpServerv4ScopeStatistics -ErrorAction SilentlyContinue)) {
    $stats[$st.ScopeId.IPAddressToString] = $st
}
$rows = @()
foreach ($sc in @(Get-DhcpServerv4Scope -ErrorAction SilentlyContinue)) {
    $id = $sc.ScopeId.IPAddressToString
    $st = $stats[$id]
    $rows += [pscustomobject]@{
        scopeId         = $id
        name            = $sc.Name
        description     = $sc.Description
        state           = $sc.State.ToString()
        startRange      = $sc.StartRange.IPAddressToString
        endRange        = $sc.EndRange.IPAddressToString
        addressesFree   = if ($st) { $st.AddressesFree } else { $null }
        addressesInUse  = if ($st) { $st.AddressesInUse } else { $null }
        percentageInUse = if ($st) { [math]::Round($st.PercentageInUse, 1) } else { $null }
    }
}
$rows | ConvertTo-Json -Depth 4 -Compress
"""

register_script("dhcp_scopes_with_stats", _SCOPES_WITH_STATS_SCRIPT)
register_script("dhcp_server_health", _HEALTH_SCRIPT)


def _target(server: str) -> str:
    return server or config.settings.default_server or ""


def _safe_run(tgt: str, cmdlet: str, params: dict | None = None):
    """Run a whitelisted cmdlet, turning RemotingError into an (data, error) pair."""
    try:
        return run_cmdlet(tgt, cmdlet, params), None
    except RemotingError as exc:
        return None, exc.to_dict()


def _above_90pct(scopes: list) -> list:
    """Scope IDs with PercentageInUse > 90, shared by dhcp_scope_statistics and the domain rollup."""
    return [
        s.get("ScopeId") for s in scopes if isinstance(s.get("PercentageInUse"), int | float)
        and s["PercentageInUse"] > 90
    ]


def register_dhcp_domain_tools(mcp):
    """Register read-only DHCP MCP tools."""

    @mcp.tool()
    def dhcp_list_servers(server: str = "") -> dict:
        """List AD-authorized DHCP servers (Get-DhcpServerInDC).

        Args:
            server: PSRP target overriding config.settings.default_server.

        Returns:
            Envelope whose data is the list of authorized DHCP servers.
        """
        tgt = _target(server)
        data, error = _safe_run(tgt, "Get-DhcpServerInDC")
        return envelope(data=as_list(data) if error is None else None, target_server=tgt,
                         errors=[error] if error else [])

    @mcp.tool()
    def dhcp_list_scopes(server: str = "") -> dict:
        """List IPv4 scopes on a DHCP server (Get-DhcpServerv4Scope).

        Args:
            server: DHCP server to target (PSRP connection target).

        Returns:
            Envelope whose data is the list of scopes.
        """
        tgt = _target(server)
        data, error = _safe_run(tgt, "Get-DhcpServerv4Scope")
        return envelope(data=as_list(data) if error is None else None, target_server=tgt,
                         errors=[error] if error else [])

    @mcp.tool()
    def dhcp_get_scope(scope_id: str, server: str = "") -> dict:
        """Get one scope's detail plus its scope-level option overrides.

        Args:
            scope_id: Scope ID (e.g. "10.1.2.0").
            server: DHCP server to target.

        Returns:
            Envelope whose data is {"scope": ..., "options": [...]}. A failure
            fetching either half is reported in errors without failing the call.
        """
        tgt = _target(server)
        errors = []
        scope_data, scope_error = _safe_run(tgt, "Get-DhcpServerv4Scope", {"ScopeId": scope_id})
        if scope_error:
            errors.append(scope_error)
        option_data, option_error = _safe_run(tgt, "Get-DhcpServerv4OptionValue", {"ScopeId": scope_id})
        if option_error:
            errors.append(option_error)
        scope_list = as_list(scope_data)
        data = {
            "scope": scope_list[0] if scope_list else None,
            "options": as_list(option_data),
        }
        return envelope(data=data, target_server=tgt, errors=errors)

    @mcp.tool()
    def dhcp_scope_statistics(scope_id: str = "", server: str = "") -> dict:
        """Scope utilization/exhaustion stats (Get-DhcpServerv4ScopeStatistics).

        Args:
            scope_id: Restrict to one scope; empty returns all scopes on server.
            server: DHCP server to target.

        Returns:
            Envelope whose data is {"scopes": [...], "summary": {"above_90pct":
            [scope ids with PercentageInUse > 90]}}.
        """
        tgt = _target(server)
        params = {"ScopeId": scope_id} if scope_id else None
        data, error = _safe_run(tgt, "Get-DhcpServerv4ScopeStatistics", params)
        if error:
            return envelope(data=None, target_server=tgt, errors=[error])
        scopes = as_list(data)
        return envelope(data={"scopes": scopes, "summary": {"above_90pct": _above_90pct(scopes)}},
                         target_server=tgt)

    @mcp.tool()
    def dhcp_list_leases(scope_id: str, server: str = "", limit: int = 0, offset: int = 0) -> dict:
        """List leases for a scope (Get-DhcpServerv4Lease), paged.

        Args:
            scope_id: Scope ID to list leases for (required).
            server: DHCP server to target.
            limit: Max leases to return (0 = server default).
            offset: Number of leases to skip before paging.

        Returns:
            Envelope whose data is the page of leases; truncated is True when
            more leases exist beyond this page.
        """
        tgt = _target(server)
        data, error = _safe_run(tgt, "Get-DhcpServerv4Lease", {"ScopeId": scope_id})
        if error:
            return envelope(data=None, target_server=tgt, errors=[error])
        _all = as_list(data)
        page, truncated = paginate(_all, limit or None, offset)
        total = len(_all)
        return envelope(data=page, target_server=tgt, truncated=truncated, total=total)

    @mcp.tool()
    def dhcp_list_reservations(scope_id: str, server: str = "") -> dict:
        """List reservations for a scope (Get-DhcpServerv4Reservation).

        Args:
            scope_id: Scope ID to list reservations for (required).
            server: DHCP server to target.

        Returns:
            Envelope whose data is the list of reservations.
        """
        tgt = _target(server)
        data, error = _safe_run(tgt, "Get-DhcpServerv4Reservation", {"ScopeId": scope_id})
        return envelope(data=as_list(data) if error is None else None, target_server=tgt,
                         errors=[error] if error else [])

    @mcp.tool()
    def dhcp_list_options(server: str = "", scope_id: str = "", policy_name: str = "") -> dict:
        """List DHCP option values (Get-DhcpServerv4OptionValue).

        Level is server-wide by default; pass scope_id for scope-level options
        or policy_name for policy-level options (policy_name takes precedence
        if both are given).

        Args:
            server: DHCP server to target.
            scope_id: Optional scope ID for scope-level options.
            policy_name: Optional policy name for policy-level options.

        Returns:
            Envelope whose data is the list of option values.
        """
        tgt = _target(server)
        params: dict = {}
        if policy_name:
            params["PolicyName"] = policy_name
        elif scope_id:
            params["ScopeId"] = scope_id
        data, error = _safe_run(tgt, "Get-DhcpServerv4OptionValue", params or None)
        return envelope(data=as_list(data) if error is None else None, target_server=tgt,
                         errors=[error] if error else [])

    @mcp.tool()
    def dhcp_list_policies(scope_id: str = "", server: str = "") -> dict:
        """List DHCP policies (Get-DhcpServerv4Policy), optionally scoped.

        Args:
            scope_id: Restrict to one scope's policies; empty lists server-level policies.
            server: DHCP server to target.

        Returns:
            Envelope whose data is the list of policies.
        """
        tgt = _target(server)
        params = {"ScopeId": scope_id} if scope_id else None
        data, error = _safe_run(tgt, "Get-DhcpServerv4Policy", params)
        return envelope(data=as_list(data) if error is None else None, target_server=tgt,
                         errors=[error] if error else [])

    @mcp.tool()
    def dhcp_list_superscopes(server: str = "") -> dict:
        """List superscopes (Get-DhcpServerv4Superscope).

        Args:
            server: DHCP server to target.

        Returns:
            Envelope whose data is the list of superscopes.
        """
        tgt = _target(server)
        data, error = _safe_run(tgt, "Get-DhcpServerv4Superscope")
        return envelope(data=as_list(data) if error is None else None, target_server=tgt,
                         errors=[error] if error else [])

    @mcp.tool()
    def dhcp_failover_status(server: str = "") -> dict:
        """Failover relationship state (Get-DhcpServerv4Failover).

        Args:
            server: DHCP server to target.

        Returns:
            Envelope whose data is the list of failover relationships (state,
            partner server, mode).
        """
        tgt = _target(server)
        data, error = _safe_run(tgt, "Get-DhcpServerv4Failover")
        return envelope(data=as_list(data) if error is None else None, target_server=tgt,
                         errors=[error] if error else [])

    @mcp.tool()
    def dhcp_list_exclusions(scope_id: str, server: str = "") -> dict:
        """List exclusion ranges for a scope (Get-DhcpServerv4ExclusionRange).

        Args:
            scope_id: Scope ID to list exclusions for (required).
            server: DHCP server to target.

        Returns:
            Envelope whose data is the list of exclusion ranges.
        """
        tgt = _target(server)
        data, error = _safe_run(tgt, "Get-DhcpServerv4ExclusionRange", {"ScopeId": scope_id})
        return envelope(data=as_list(data) if error is None else None, target_server=tgt,
                         errors=[error] if error else [])

    @mcp.tool()
    def dhcp_server_bindings(server: str = "") -> dict:
        """List network interface bindings (Get-DhcpServerv4Binding); a disabled binding on a
        multi-homed server is a classic "scope not answering" cause.

        Args:
            server: DHCP server to target.

        Returns:
            Envelope whose data is the list of interface bindings. An EMPTY list
            is itself the finding: the server has no enabled binding and cannot
            serve any scope. Observed on a live DC whose NIC took its address
            from another DHCP server — it logged DHCP-Server 1035/1036/1041 and
            answered nothing despite an active scope.
        """
        tgt = _target(server)
        data, error = _safe_run(tgt, "Get-DhcpServerv4Binding")
        return envelope(data=as_list(data) if error is None else None, target_server=tgt,
                         errors=[error] if error else [])

    @mcp.tool()
    def dhcp_server_settings(server: str = "") -> dict:
        """Server-level settings: conflict detection attempts, activation state (Get-DhcpServerSetting).

        Args:
            server: DHCP server to target.

        Returns:
            Envelope whose data is the server settings object.
        """
        tgt = _target(server)
        data, error = _safe_run(tgt, "Get-DhcpServerSetting")
        return envelope(data=data if error is None else None, target_server=tgt,
                         errors=[error] if error else [])

    @mcp.tool()
    def dhcp_domain_scope_health(server: str = "") -> dict:
        """Domain-wide scope utilization rollup: fan out over every authorized DHCP server.

        Args:
            server: PSRP target used only to run Get-DhcpServerInDC (the server list source).

        Returns:
            Envelope whose data maps dhcp server -> {"scopes": [...], "summary":
            {"above_90pct": [...]}}, per-server via Get-DhcpServerv4ScopeStatistics.
            Unreachable servers land in errors, not a hard failure.
        """
        tgt = _target(server)
        dhcp_servers_data, list_error = _safe_run(tgt, "Get-DhcpServerInDC")
        if list_error:
            return envelope(data=None, target_server=tgt, errors=[list_error])
        servers = [s.get("DnsName") for s in as_list(dhcp_servers_data) if s.get("DnsName")]

        def probe(srv):
            scopes = as_list(run_cmdlet(srv, "Get-DhcpServerv4ScopeStatistics"))
            return {"scopes": scopes, "summary": {"above_90pct": _above_90pct(scopes)}}

        results, errors = fan_out(servers, probe)
        return envelope(data=results, target_server=servers, errors=errors)

    @mcp.tool()
    def dhcp_find_scope(query: str = "", server: str = "", limit: int = 0, offset: int = 0) -> dict:
        """Find DHCP scopes ANYWHERE in the domain by name/description/subnet, with free-IP counts.

        Use this when the question names a PLACE rather than a server — "how many
        free IPs are left in BGU", "is the Tel Aviv scope nearly full", "which
        scopes are running out". You do NOT need to know which DHCP server hosts
        the scope: this enumerates every AD-authorized DHCP server
        (Get-DhcpServerInDC) and searches all of their scopes in parallel.

        Args:
            query: Case-insensitive substring matched against scope name,
                description and scope ID. Empty returns every scope in the domain.
            server: PSRP target used only to fetch the DHCP server list.
            limit: Max scopes to return (0 = server default).
            offset: Offset for pagination.

        Returns:
            Envelope whose data is a flat list of matching scopes sorted by
            utilization (fullest first), each with ``server``, ``scopeId``,
            ``name``, ``description``, ``state``, ``startRange``/``endRange``,
            ``addressesFree``, ``addressesInUse``, ``percentageInUse``.
            Unreachable DHCP servers land in errors, not a hard failure.
        """
        tgt = _target(server)
        dhcp_servers_data, list_error = _safe_run(tgt, "Get-DhcpServerInDC")
        if list_error:
            return envelope(data=None, target_server=tgt, errors=[list_error])
        servers = [s.get("DnsName") for s in as_list(dhcp_servers_data) if s.get("DnsName")]

        results, errors = fan_out(
            servers, lambda srv: as_list(run_script(srv, "dhcp_scopes_with_stats"))
        )

        needle = query.strip().lower()
        matches = []
        for srv, rows in (results or {}).items():
            for row in rows or []:
                hay = " ".join(str(row.get(k) or "") for k in ("name", "description", "scopeId")).lower()
                if not needle or needle in hay:
                    matches.append({"server": srv, **row})
        matches.sort(key=lambda r: r.get("percentageInUse") or 0, reverse=True)
        _all = matches
        page, truncated = paginate(_all, limit or None, offset)
        total = len(_all)
        return envelope(data=page, target_server=servers, truncated=truncated, errors=errors, total=total)

    @mcp.tool()
    def dhcp_server_health(server: str = "") -> dict:
        """Composite health check: service state, v4 statistics, failover state.

        Runs the registered ``dhcp_server_health`` script (Get-Service dhcpserver
        + Get-DhcpServerv4Statistics + Get-DhcpServerv4Failover) in one round trip.

        Args:
            server: DHCP server to target.

        Returns:
            Envelope whose data is {"ServiceStatus", "Statistics", "Failover"}.
        """
        tgt = _target(server)
        try:
            data = run_script(tgt, "dhcp_server_health")
            return envelope(data=data, target_server=tgt)
        except RemotingError as exc:
            return envelope(data=None, target_server=tgt, errors=[exc.to_dict()])


def register_dhcp_domain_write_tools(mcp):
    """Register gated DHCP write tools (invisible unless the dhcp gate is open)."""

    @write_tool(mcp, "dhcp")
    def dhcp_add_reservation(
        scope_id: str,
        ip_address: str,
        client_id: str,
        name: str = "",
        description: str = "",
        server: str = "",
        dry_run: bool = True,
    ) -> dict:
        """Add a DHCP reservation (Add-DhcpServerv4Reservation).

        Args:
            scope_id: Scope ID the reservation belongs to.
            ip_address: IP address to reserve.
            client_id: Client MAC address (as accepted by the cmdlet, e.g. "00-11-22-33-44-55").
            name: Optional reservation display name.
            description: Optional description.
            server: DHCP server to target.
            dry_run: When True (default), return the planned cmdlet call without executing it.

        Returns:
            Envelope with the planned or executed result.
        """
        params = {"ScopeId": scope_id, "IPAddress": ip_address, "ClientId": client_id}
        if name:
            params["Name"] = name
        if description:
            params["Description"] = description
        return plan_or_run(_target(server), "Add-DhcpServerv4Reservation", params, dry_run)

    @write_tool(mcp, "dhcp", destructive_target="ip_address")
    def dhcp_remove_reservation(
        ip_address: str,
        server: str = "",
        dry_run: bool = True,
        confirm: str = "",
    ) -> dict:
        """Remove a DHCP reservation by IP (Remove-DhcpServerv4Reservation). Destructive.

        Args:
            ip_address: Reserved IP address to remove.
            server: DHCP server to target.
            dry_run: When True (default), return the planned cmdlet call without executing it.
            confirm: Must exactly equal ip_address to allow a non-dry-run execution.

        Returns:
            Envelope with the planned or executed result, or a blocked-confirm error.
        """
        return plan_or_run(_target(server), "Remove-DhcpServerv4Reservation", {"IPAddress": ip_address}, dry_run)

    @write_tool(mcp, "dhcp", destructive_target="scope_id")
    def dhcp_set_scope_state(
        scope_id: str,
        state: Literal["Active", "Inactive"],
        server: str = "",
        dry_run: bool = True,
        confirm: str = "",
    ) -> dict:
        """Set a scope's Active/Inactive state (Set-DhcpServerv4Scope -State). Destructive.

        Args:
            scope_id: Scope ID to update.
            state: "Active" or "Inactive".
            server: DHCP server to target.
            dry_run: When True (default), return the planned cmdlet call without executing it.
            confirm: Must exactly equal scope_id to allow a non-dry-run execution.

        Returns:
            Envelope with the planned or executed result, or a blocked-confirm error.
        """
        return plan_or_run(
            _target(server), "Set-DhcpServerv4Scope", {"ScopeId": scope_id, "State": state}, dry_run
        )

    @write_tool(mcp, "dhcp")
    def dhcp_create_scope(
        name: str,
        start_range: str,
        end_range: str,
        subnet_mask: str,
        description: str = "",
        state: Literal["Active", "Inactive"] = "Active",
        server: str = "",
        dry_run: bool = True,
    ) -> dict:
        """Create a new IPv4 scope (Add-DhcpServerv4Scope).

        Args:
            name: Scope name.
            start_range: First address of the scope range.
            end_range: Last address of the scope range.
            subnet_mask: Scope subnet mask.
            description: Optional description.
            state: "Active" or "Inactive" (default "Active").
            server: DHCP server to target.
            dry_run: When True (default), return the planned cmdlet call without executing it.

        Returns:
            Envelope with the planned or executed result.
        """
        params = {
            "Name": name,
            "StartRange": start_range,
            "EndRange": end_range,
            "SubnetMask": subnet_mask,
            "State": state,
        }
        if description:
            params["Description"] = description
        return plan_or_run(_target(server), "Add-DhcpServerv4Scope", params, dry_run)

    @write_tool(mcp, "dhcp")
    def dhcp_set_option(
        option_id: int,
        value: str,
        scope_id: str = "",
        policy_name: str = "",
        server: str = "",
        dry_run: bool = True,
    ) -> dict:
        """Set a DHCP option value (Set-DhcpServerv4OptionValue).

        Level is server-wide by default; pass scope_id for scope-level or
        policy_name for policy-level (policy_name takes precedence if both given).

        Args:
            option_id: DHCP option ID (e.g. 6 for DNS servers).
            value: Option value to set.
            scope_id: Optional scope ID for scope-level option.
            policy_name: Optional policy name for policy-level option.
            server: DHCP server to target.
            dry_run: When True (default), return the planned cmdlet call without executing it.

        Returns:
            Envelope with the planned or executed result.
        """
        params: dict = {"OptionId": option_id, "Value": value}
        if policy_name:
            params["PolicyName"] = policy_name
        elif scope_id:
            params["ScopeId"] = scope_id
        return plan_or_run(_target(server), "Set-DhcpServerv4OptionValue", params, dry_run)

    @write_tool(mcp, "dhcp", destructive_target="ip_address")
    def dhcp_delete_lease(
        ip_address: str,
        scope_id: str = "",
        server: str = "",
        dry_run: bool = True,
        confirm: str = "",
    ) -> dict:
        """Delete a DHCP lease by IP (Remove-DhcpServerv4Lease). Destructive.

        Args:
            ip_address: Leased IP address to remove.
            scope_id: Optional scope ID (narrows the lookup).
            server: DHCP server to target.
            dry_run: When True (default), return the planned cmdlet call without executing it.
            confirm: Must exactly equal ip_address to allow a non-dry-run execution.

        Returns:
            Envelope with the planned or executed result, or a blocked-confirm error.
        """
        params = {"IPAddress": ip_address}
        if scope_id:
            params["ScopeId"] = scope_id
        return plan_or_run(_target(server), "Remove-DhcpServerv4Lease", params, dry_run)

    @write_tool(mcp, "dhcp")
    def dhcp_replicate_failover(
        failover_name: str,
        server: str = "",
        dry_run: bool = True,
    ) -> dict:
        """Force failover replication (Invoke-DhcpServerv4FailoverReplication).

        Not destructive (replicates existing scope config to the partner) but
        write-gated since it mutates the partner server's state.

        Args:
            failover_name: Failover relationship name to replicate.
            server: DHCP server to target.
            dry_run: When True (default), return the planned cmdlet call without executing it.

        Returns:
            Envelope with the planned or executed result.
        """
        # Force suppresses the interactive confirmation prompt, which would fail in a
        # non-interactive PSRP runspace (doc examples always pass -Force).
        return plan_or_run(_target(server), "Invoke-DhcpServerv4FailoverReplication",
                           {"Name": failover_name, "Force": True},
                            dry_run)
