"""DFS namespace (DFS-N) and DFS Replication (DFS-R) live-domain tools.

Reads run whitelisted cmdlets or fixed registered scripts over PSRP via
``app.remoting``. Writes are gated per ``docs/CONTRACT.md`` and registered
only when both ``MCP_ENABLE_WRITES`` and ``MCP_ENABLE_WRITES_DFS`` are set.

Uncertainty flags (Windows Server 2016+, do not guess further):
- ``dfsr_set_schedule`` only toggles ``Set-DfsrGroupSchedule -Enabled``. The
  cmdlet's full per-day/per-5-minute-slot bandwidth arrays (``-Sun``..``-Sat``,
  0-32 throttle levels, ``-UseUtc``) are not implemented pending a confirmed
  scheduling requirement — flagged rather than guessed.
- Member-level schedule (``Set-DfsrConnectionSchedule``) is not implemented;
  only the group-wide toggle is exposed.
- ``dfsr_health`` uses ``Get-Service -ComputerName`` from within a registered
  script to reach other replication members; this parameter is deprecated in
  PowerShell 7+ but is expected to work under Windows PowerShell 5.1 on
  Server 2016+. Flagged for environment validation before relying on it.
- DELEGATION IS REQUIRED FOR THE WHOLE NAMESPACE, not just the two tools noted
  below. Verified live against lab-DFS1 (DFS role present, WinRM up, reachable):
  every domain-wide read -- ``dfsn_list_namespaces``, ``dfsn_get_namespace``,
  ``dfsr_list_members``, ``dfsr_health`` -- failed under NTLM with "Access to a
  CIM resource was not available to the client". The DFS cmdlets resolve domain
  DFS data by querying AD from the target host, which is a second hop; an NTLM
  PSRP session carries no credential for it. The identical cmdlets succeed when
  run locally on that host as SYSTEM. Use Kerberos with delegation (or CredSSP)
  for any deployment that reads DFS through this server; under NTLM these tools
  return AccessDenied regardless of the account's rights.
- ``dfsr_backlog`` and ``dfsr_health`` both run their per-member cmdlets
  (``Get-DfsrBacklog -SourceComputerName``, ``Get-DfsrState``/``Get-Service
  -ComputerName``) against a THIRD machine from inside a PSRP session already
  opened on ``server`` — a Kerberos double-hop that fails without resource-based
  or unconstrained delegation. Not re-architected here; when it fails, expect
  a clear per-member/per-pair ``Error`` message (e.g. "Access is denied") in
  the envelope's data/errors rather than a silent empty result.
"""

from __future__ import annotations

from typing import Literal

from app import config
from app.remoting import (
    RemotingError,
    allow_cmdlets,
    classify_ps_error,
    envelope,
    paginate,
    plan_or_run,
    register_script,
    run_cmdlet,
    run_script,
    write_tool,
)
from app.remoting.executor import as_list

allow_cmdlets(
    {
        "Get-DfsnRoot",
        "Get-DfsnRootTarget",
        "Get-DfsnFolder",
        "Get-DfsnFolderTarget",
        "Get-DfsReplicationGroup",
        "Get-DfsrMember",
        "Get-DfsrConnection",
        "Get-DfsReplicatedFolder",
        "New-DfsnRoot",
        "New-DfsnFolder",
        "New-DfsnFolderTarget",
        "Set-DfsnFolderTarget",
        "Remove-DfsnFolderTarget",
        "Add-DfsrMember",
        "Add-DfsrConnection",
        "Set-DfsrGroupSchedule",
        "Sync-DfsReplicationGroup",
        "Get-DfsrState",
        "Update-DfsrConfigurationFromAD",
    }
)


def _dfs_target(server: str) -> str | None:
    """Where to run DFS cmdlets: explicit arg, then DFS_DEFAULT_SERVER, then the DC.

    The DFS management module often is not installed on a DC, so falling straight
    back to AD_DEFAULT_SERVER made every dfs tool fail with a missing-cmdlet error
    on such a domain.
    """
    return server or config.settings.dfs_server or config.settings.default_server


# ---------------------------------------------------------------------------
# Registered scripts (fixed body, parameters travel protocol-level)
# ---------------------------------------------------------------------------

_DFSR_BACKLOG_SCRIPT = """
param($GroupName, $FolderName)
$ErrorActionPreference = 'Stop'
$connections = @(Get-DfsrConnection -GroupName $GroupName)
$results = @()
foreach ($c in $connections) {
    $source = $c.SourceComputerName
    $dest = $c.DestinationComputerName
    try {
        $bParams = @{ GroupName = $GroupName; SourceComputerName = $source; DestinationComputerName = $dest }
        if ($FolderName) { $bParams.FolderName = $FolderName }
        $backlog = @(Get-DfsrBacklog @bParams)
        $results += [PSCustomObject]@{
            Source = $source
            Destination = $dest
            BacklogCount = $backlog.Count
            Error = $null
        }
    } catch {
        $results += [PSCustomObject]@{
            Source = $source
            Destination = $dest
            BacklogCount = $null
            Error = $_.Exception.Message
        }
    }
}
$results | ConvertTo-Json -Depth 4 -Compress
"""

_DFSR_HEALTH_SCRIPT = """
param($GroupName)
$ErrorActionPreference = 'Stop'
if ($GroupName) { $members = @(Get-DfsrMember -GroupName $GroupName) } else { $members = @(Get-DfsrMember) }
$computers = $members | Select-Object -ExpandProperty ComputerName -Unique
$health = @()
foreach ($c in $computers) {
    try {
        $svc = Get-Service -ComputerName $c -Name DFSR -ErrorAction Stop
        $states = @(Get-DfsrState -ComputerName $c -ErrorAction Stop)
        $summary = $states | Group-Object State | ForEach-Object {
            [PSCustomObject]@{ State = $_.Name; Count = $_.Count }
        }
        $health += [PSCustomObject]@{
            ComputerName = $c
            ServiceStatus = $svc.Status.ToString()
            StateSummary = $summary
            Error = $null
        }
    } catch {
        $health += [PSCustomObject]@{
            ComputerName = $c
            ServiceStatus = $null
            StateSummary = @()
            Error = $_.Exception.Message
        }
    }
}
$health | ConvertTo-Json -Depth 4 -Compress
"""

register_script("dfsr_backlog_group", _DFSR_BACKLOG_SCRIPT)
register_script("dfsr_health", _DFSR_HEALTH_SCRIPT)


def _split_per_item_errors(items: list[dict], server: str) -> tuple[list[dict], list[dict]]:
    """Split a registered-script result list into (successes, structured errors).

    Each item is expected to carry an ``Error`` key populated per-pair/per-host
    by the script's own try/catch — never a raised exception for partial data.
    """
    data, errors = [], []
    for item in items:
        message = item.get("Error")
        if message:
            # Classify instead of hardcoding RemotingFailure. These per-member
            # messages are frequently "Access is denied" -- the Kerberos
            # double-hop documented at the top of this module -- and reporting
            # that as a transport fault sends an operator to the network when
            # the fix is delegation.
            errors.append(classify_ps_error(message, server).to_dict())
        else:
            data.append(item)
    return data, errors


def register_dfs_domain_tools(mcp):
    """Register DFS-N/DFS-R read-only tools."""

    @mcp.tool()
    def dfsn_list_namespaces(server: str = "", limit: int = 0, offset: int = 0) -> dict:
        """List domain-based DFS namespaces (Get-DfsnRoot).

        Args:
            server: Host to run the DFS cmdlets on; defaults to
                DFS_DEFAULT_SERVER, then AD_DEFAULT_SERVER.
            limit: Max items to return (0 = server default).
            offset: Items to skip before applying limit.

        Returns:
            Envelope whose data is a page of namespace root objects.
        """
        target = _dfs_target(server)
        errors: list[dict] = []
        items: list = []
        try:
            items = as_list(run_cmdlet(target, "Get-DfsnRoot", {}))
        except RemotingError as exc:
            errors.append(exc.to_dict())
        _all = items
        page, truncated = paginate(_all, limit or None, offset)
        total = len(_all)
        return envelope(data=page, target_server=target, truncated=truncated, errors=errors, total=total)

    @mcp.tool()
    def dfsn_get_namespace(path: str, server: str = "") -> dict:
        """Get one namespace root's detail plus its root targets.

        Args:
            path: Namespace UNC path, e.g. ``\\\\domain\\namespace``.
            server: Host to run the DFS cmdlets on; defaults to
                DFS_DEFAULT_SERVER, then AD_DEFAULT_SERVER.

        Returns:
            Envelope whose data is ``{"root": ..., "targets": [...]}``. Either
            key may be missing if its cmdlet failed; see errors.
        """
        target = _dfs_target(server)
        errors: list[dict] = []
        data: dict = {}
        try:
            data["root"] = as_list(run_cmdlet(target, "Get-DfsnRoot", {"Path": path}))
        except RemotingError as exc:
            errors.append(exc.to_dict())
        try:
            data["targets"] = as_list(run_cmdlet(target, "Get-DfsnRootTarget", {"Path": path}))
        except RemotingError as exc:
            errors.append(exc.to_dict())
        return envelope(data=data, target_server=target, errors=errors)

    @mcp.tool()
    def dfsn_list_folders(namespace_path: str, server: str = "", limit: int = 0, offset: int = 0) -> dict:
        """List folders under a namespace (Get-DfsnFolder).

        Args:
            namespace_path: Namespace UNC path, e.g. ``\\\\domain\\namespace``.
            server: Host to run the DFS cmdlets on; defaults to
                DFS_DEFAULT_SERVER, then AD_DEFAULT_SERVER.
            limit: Max items to return (0 = server default).
            offset: Items to skip before applying limit.

        Returns:
            Envelope whose data is a page of DFS folder objects.
        """
        target = _dfs_target(server)
        errors: list[dict] = []
        items: list = []
        wildcard_path = namespace_path.rstrip("\\") + "\\*"
        try:
            items = as_list(run_cmdlet(target, "Get-DfsnFolder", {"Path": wildcard_path}))
        except RemotingError as exc:
            errors.append(exc.to_dict())
        _all = items
        page, truncated = paginate(_all, limit or None, offset)
        total = len(_all)
        return envelope(data=page, target_server=target, truncated=truncated, errors=errors, total=total)

    @mcp.tool()
    def dfsn_list_folder_targets(folder_path: str, server: str = "") -> dict:
        """List folder targets for one DFS folder (Get-DfsnFolderTarget).

        Args:
            folder_path: Full DFS folder UNC path.
            server: Host to run the DFS cmdlets on; defaults to
                DFS_DEFAULT_SERVER, then AD_DEFAULT_SERVER.

        Returns:
            Envelope whose data is the list of folder target objects.
        """
        target = _dfs_target(server)
        errors: list[dict] = []
        items: list = []
        try:
            items = as_list(run_cmdlet(target, "Get-DfsnFolderTarget", {"Path": folder_path}))
        except RemotingError as exc:
            errors.append(exc.to_dict())
        return envelope(data=items, target_server=target, errors=errors)

    @mcp.tool()
    def dfsn_get_referral_settings(namespace_path: str, folder_path: str = "", server: str = "") -> dict:
        """Get root-level and (optionally) folder-level referral/ordering settings.

        Args:
            namespace_path: Namespace UNC path to read root referral settings for
                (e.g. site costing, in-site referrals, target failback, TTL).
            folder_path: Optional DFS folder UNC path to also read folder-level
                referral settings for; skipped if empty.
            server: Host to run the DFS cmdlets on; defaults to
                DFS_DEFAULT_SERVER, then AD_DEFAULT_SERVER.

        Returns:
            Envelope whose data is ``{"root": {...}, "folder": {...} | None}``.
        """
        target = _dfs_target(server)
        errors: list[dict] = []
        data: dict = {"root": None, "folder": None}
        try:
            root = as_list(run_cmdlet(target, "Get-DfsnRoot", {"Path": namespace_path}))
            data["root"] = root[0] if root else None
        except RemotingError as exc:
            errors.append(exc.to_dict())
        if folder_path:
            try:
                folder = as_list(run_cmdlet(target, "Get-DfsnFolder", {"Path": folder_path}))
                data["folder"] = folder[0] if folder else None
            except RemotingError as exc:
                errors.append(exc.to_dict())
        return envelope(data=data, target_server=target, errors=errors)

    @mcp.tool()
    def dfsr_list_replication_groups(server: str = "", limit: int = 0, offset: int = 0) -> dict:
        """List DFS Replication groups (Get-DfsReplicationGroup).

        Args:
            server: Host to run the DFS cmdlets on; defaults to
                DFS_DEFAULT_SERVER, then AD_DEFAULT_SERVER.
            limit: Max items to return (0 = server default).
            offset: Items to skip before applying limit.

        Returns:
            Envelope whose data is a page of replication group objects.
        """
        target = _dfs_target(server)
        errors: list[dict] = []
        items: list = []
        try:
            items = as_list(run_cmdlet(target, "Get-DfsReplicationGroup", {}))
        except RemotingError as exc:
            errors.append(exc.to_dict())
        _all = items
        page, truncated = paginate(_all, limit or None, offset)
        total = len(_all)
        return envelope(data=page, target_server=target, truncated=truncated, errors=errors, total=total)

    @mcp.tool()
    def dfsr_list_members(group_name: str = "", server: str = "", limit: int = 0, offset: int = 0) -> dict:
        """List DFS-R members (Get-DfsrMember), optionally scoped to one group.

        Args:
            group_name: Replication group name; empty lists members of all groups.
            server: Host to run the DFS cmdlets on; defaults to
                DFS_DEFAULT_SERVER, then AD_DEFAULT_SERVER.
            limit: Max items to return (0 = server default).
            offset: Items to skip before applying limit.

        Returns:
            Envelope whose data is a page of member objects.
        """
        target = _dfs_target(server)
        params = {"GroupName": group_name} if group_name else {}
        errors: list[dict] = []
        items: list = []
        try:
            items = as_list(run_cmdlet(target, "Get-DfsrMember", params))
        except RemotingError as exc:
            errors.append(exc.to_dict())
        _all = items
        page, truncated = paginate(_all, limit or None, offset)
        total = len(_all)
        return envelope(data=page, target_server=target, truncated=truncated, errors=errors, total=total)

    @mcp.tool()
    def dfsr_list_connections(group_name: str, server: str = "", limit: int = 0, offset: int = 0) -> dict:
        """List DFS-R connections for one replication group (Get-DfsrConnection).

        Args:
            group_name: Replication group name.
            server: Host to run the DFS cmdlets on; defaults to
                DFS_DEFAULT_SERVER, then AD_DEFAULT_SERVER.
            limit: Max items to return (0 = server default).
            offset: Items to skip before applying limit.

        Returns:
            Envelope whose data is a page of connection objects.
        """
        target = _dfs_target(server)
        errors: list[dict] = []
        items: list = []
        try:
            items = as_list(run_cmdlet(target, "Get-DfsrConnection", {"GroupName": group_name}))
        except RemotingError as exc:
            errors.append(exc.to_dict())
        _all = items
        page, truncated = paginate(_all, limit or None, offset)
        total = len(_all)
        return envelope(data=page, target_server=target, truncated=truncated, errors=errors, total=total)

    @mcp.tool()
    def dfsr_list_replicated_folders(
        group_name: str = "", server: str = "", limit: int = 0, offset: int = 0
    ) -> dict:
        """List replicated folders (Get-DfsReplicatedFolder), optionally scoped to a group.

        Args:
            group_name: Replication group name; empty lists folders across all groups.
            server: Host to run the DFS cmdlets on; defaults to
                DFS_DEFAULT_SERVER, then AD_DEFAULT_SERVER.
            limit: Max items to return (0 = server default).
            offset: Items to skip before applying limit.

        Returns:
            Envelope whose data is a page of replicated folder objects.
        """
        target = _dfs_target(server)
        params = {"GroupName": group_name} if group_name else {}
        errors: list[dict] = []
        items: list = []
        try:
            items = as_list(run_cmdlet(target, "Get-DfsReplicatedFolder", params))
        except RemotingError as exc:
            errors.append(exc.to_dict())
        _all = items
        page, truncated = paginate(_all, limit or None, offset)
        total = len(_all)
        return envelope(data=page, target_server=target, truncated=truncated, errors=errors, total=total)

    @mcp.tool()
    def dfsr_backlog(
        group_name: str, folder_name: str = "", server: str = "", limit: int = 0, offset: int = 0
    ) -> dict:
        """Check DFS-R backlog across every connection of a group (server-side script).

        Iterates the group's actual configured connections (Get-DfsrConnection)
        and runs Get-DfsrBacklog per source/destination pair server-side, so a
        single failing pair never aborts the whole check.

        Args:
            group_name: Replication group name.
            folder_name: Optional single replicated folder to scope the check to;
                empty checks the whole group.
            server: Target server that executes the script; defaults to
                config.settings.default_server.
            limit: Max result pairs to return (0 = server default).
            offset: Pairs to skip before applying limit.

        Returns:
            Envelope whose data is a page of ``{Source, Destination, BacklogCount}``
            entries; per-pair failures land in errors instead of aborting the call.
        """
        target = _dfs_target(server)
        params = {"GroupName": group_name}
        if folder_name:
            params["FolderName"] = folder_name
        errors: list[dict] = []
        successes: list[dict] = []
        try:
            raw = as_list(run_script(target, "dfsr_backlog_group", params))
            successes, errors = _split_per_item_errors(raw, target)
        except RemotingError as exc:
            errors.append(exc.to_dict())
        _all = successes
        page, truncated = paginate(_all, limit or None, offset)
        total = len(_all)
        return envelope(data=page, target_server=target, truncated=truncated, errors=errors, total=total)

    @mcp.tool()
    def dfsr_health(group_name: str = "", server: str = "", limit: int = 0, offset: int = 0) -> dict:
        """Composite DFS-R health: service state + summarized Get-DfsrState per member.

        Get-DfsrState output can be very large across 49 DCs; the script
        summarizes it server-side into per-state counts before returning JSON.

        Args:
            group_name: Optional replication group to scope members to; empty
                checks members of all groups.
            server: Target server that executes the script; defaults to
                config.settings.default_server.
            limit: Max member entries to return (0 = server default).
            offset: Entries to skip before applying limit.

        Returns:
            Envelope whose data is a page of per-member
            ``{ComputerName, ServiceStatus, StateSummary}`` objects; per-member
            failures land in errors instead of aborting the call.
        """
        target = _dfs_target(server)
        params = {"GroupName": group_name} if group_name else {}
        errors: list[dict] = []
        successes: list[dict] = []
        try:
            raw = as_list(run_script(target, "dfsr_health", params))
            successes, errors = _split_per_item_errors(raw, target)
        except RemotingError as exc:
            errors.append(exc.to_dict())
        _all = successes
        page, truncated = paginate(_all, limit or None, offset)
        total = len(_all)
        return envelope(data=page, target_server=target, truncated=truncated, errors=errors, total=total)

    @mcp.tool()
    def dfsr_member_state(member: str, group_name: str = "", limit: int = 0, offset: int = 0) -> dict:
        """Get Get-DfsrState directly from one member (no double-hop; PSRP session opens on `member` itself).

        Args:
            member: FQDN of the replication member to query directly.
            group_name: Optional replication group to scope state to; empty gets all.
            limit: Max items to return (0 = server default).
            offset: Items to skip before applying limit.

        Returns:
            Envelope whose data is a page of Get-DfsrState result objects.
        """
        target = member
        params = {"GroupName": group_name} if group_name else {}
        errors: list[dict] = []
        items: list = []
        try:
            items = as_list(run_cmdlet(target, "Get-DfsrState", params))
        except RemotingError as exc:
            errors.append(exc.to_dict())
        _all = items
        page, truncated = paginate(_all, limit or None, offset)
        total = len(_all)
        return envelope(data=page, target_server=target, truncated=truncated, errors=errors, total=total)


def register_dfs_domain_write_tools(mcp):
    """Register DFS-N/DFS-R write tools, gated by MCP_ENABLE_WRITES(_DFS)."""

    @write_tool(mcp, "dfs")
    def dfsn_new_namespace(
        path: str, target_path: str, dfs_type: str = "DomainV2", server: str = "", dry_run: bool = True
    ) -> dict:
        """Create a new DFS namespace root (New-DfsnRoot).

        Args:
            path: Namespace UNC path to create, e.g. ``\\\\domain\\namespace``.
            target_path: UNC path of the first namespace server share.
            dfs_type: Namespace type; "DomainV2" (default) or "DomainV1".
            server: Target server to execute on; defaults to
                config.settings.default_server.
            dry_run: When True (default), returns the planned invocation only.

        Returns:
            Envelope with the planned or executed cmdlet result.
        """
        target = _dfs_target(server)
        params = {"Path": path, "TargetPath": target_path, "Type": dfs_type}
        return plan_or_run(target, "New-DfsnRoot", params, dry_run)

    @write_tool(mcp, "dfs")
    def dfsn_add_folder(path: str, target_path: str = "", server: str = "", dry_run: bool = True) -> dict:
        """Create a new DFS folder (New-DfsnFolder).

        Args:
            path: Full DFS folder UNC path to create.
            target_path: Optional first folder target UNC path.
            server: Target server to execute on; defaults to
                config.settings.default_server.
            dry_run: When True (default), returns the planned invocation only.

        Returns:
            Envelope with the planned or executed cmdlet result.
        """
        target = _dfs_target(server)
        params = {"Path": path}
        if target_path:
            params["TargetPath"] = target_path
        return plan_or_run(target, "New-DfsnFolder", params, dry_run)

    @write_tool(mcp, "dfs")
    def dfsn_add_folder_target(path: str, target_path: str, server: str = "", dry_run: bool = True) -> dict:
        """Add a folder target to an existing DFS folder (New-DfsnFolderTarget).

        Args:
            path: Full DFS folder UNC path.
            target_path: UNC path of the target share to add.
            server: Target server to execute on; defaults to
                config.settings.default_server.
            dry_run: When True (default), returns the planned invocation only.

        Returns:
            Envelope with the planned or executed cmdlet result.
        """
        target = _dfs_target(server)
        params = {"Path": path, "TargetPath": target_path}
        return plan_or_run(target, "New-DfsnFolderTarget", params, dry_run)

    @write_tool(mcp, "dfs")
    def dfsn_set_target_state(
        path: str, target_path: str, state: Literal["Online", "Offline"],
        server: str = "", dry_run: bool = True
    ) -> dict:
        """Set a folder target's state (Set-DfsnFolderTarget -State).

        Args:
            path: Full DFS folder UNC path.
            target_path: UNC path of the target whose state to set.
            state: "Online" or "Offline".
            server: Target server to execute on; defaults to
                config.settings.default_server.
            dry_run: When True (default), returns the planned invocation only.

        Returns:
            Envelope with the planned or executed cmdlet result.
        """
        target = _dfs_target(server)
        params = {"Path": path, "TargetPath": target_path, "State": state}
        return plan_or_run(target, "Set-DfsnFolderTarget", params, dry_run)

    @write_tool(mcp, "dfs", destructive_target="target_path")
    def dfsn_remove_folder_target(
        path: str, target_path: str, server: str = "", dry_run: bool = True, confirm: str = ""
    ) -> dict:
        """Remove a folder target (Remove-DfsnFolderTarget). Destructive.

        Args:
            path: Full DFS folder UNC path.
            target_path: UNC path of the target to remove. Non-dry-run calls
                require ``confirm`` to equal this value exactly.
            server: Target server to execute on; defaults to
                config.settings.default_server.
            dry_run: When True (default), returns the planned invocation only.
            confirm: Must equal ``target_path`` to allow a non-dry-run call.

        Returns:
            Envelope with the planned or executed cmdlet result, or a blocked
            envelope if confirm does not match.
        """
        target = _dfs_target(server)
        # Force suppresses the confirmation prompt (fails in a non-interactive runspace).
        params = {"Path": path, "TargetPath": target_path, "Force": True}
        return plan_or_run(target, "Remove-DfsnFolderTarget", params, dry_run)

    @write_tool(mcp, "dfs")
    def dfsr_add_member(group_name: str, computer_name: str, server: str = "", dry_run: bool = True) -> dict:
        """Add a computer as a member of a replication group (Add-DfsrMember).

        Args:
            group_name: Replication group name.
            computer_name: Computer to add as a member.
            server: Target server to execute on; defaults to
                config.settings.default_server.
            dry_run: When True (default), returns the planned invocation only.

        Returns:
            Envelope with the planned or executed cmdlet result.
        """
        target = _dfs_target(server)
        params = {"GroupName": group_name, "ComputerName": computer_name}
        return plan_or_run(target, "Add-DfsrMember", params, dry_run)

    @write_tool(mcp, "dfs")
    def dfsr_add_connection(
        group_name: str,
        source_computer_name: str,
        destination_computer_name: str,
        server: str = "",
        dry_run: bool = True,
    ) -> dict:
        """Add a replication connection between two members (Add-DfsrConnection).

        Args:
            group_name: Replication group name.
            source_computer_name: Source member computer name.
            destination_computer_name: Destination member computer name.
            server: Target server to execute on; defaults to
                config.settings.default_server.
            dry_run: When True (default), returns the planned invocation only.

        Returns:
            Envelope with the planned or executed cmdlet result.
        """
        target = _dfs_target(server)
        params = {
            "GroupName": group_name,
            "SourceComputerName": source_computer_name,
            "DestinationComputerName": destination_computer_name,
        }
        return plan_or_run(target, "Add-DfsrConnection", params, dry_run)

    @write_tool(mcp, "dfs")
    def dfsr_set_schedule(group_name: str, enabled: bool = True, server: str = "", dry_run: bool = True) -> dict:
        """Toggle a replication group's schedule (Set-DfsrGroupSchedule -Enabled).

        Only the group-wide enable/disable toggle is implemented. The cmdlet's
        full per-day/per-5-minute-slot bandwidth arrays are not implemented —
        flagged in the module docstring rather than guessed. Member-level
        schedule (Set-DfsrConnectionSchedule) is not implemented either.

        Args:
            group_name: Replication group name.
            enabled: True enables the group's replication schedule, False disables it.
            server: Target server to execute on; defaults to
                config.settings.default_server.
            dry_run: When True (default), returns the planned invocation only.

        Returns:
            Envelope with the planned or executed cmdlet result.
        """
        target = _dfs_target(server)
        params = {"GroupName": group_name, "Enabled": enabled}
        return plan_or_run(target, "Set-DfsrGroupSchedule", params, dry_run)

    @write_tool(mcp, "dfs", destructive_target="group_name")
    def dfsr_force_sync(
        group_name: str,
        source_computer: str,
        destination_computer: str,
        duration_minutes: int = 15,
        server: str = "",
        dry_run: bool = True,
        confirm: str = "",
    ) -> dict:
        """Force an immediate out-of-schedule replication sync. Destructive.

        Bypasses the configured replication schedule for one member pair
        (Sync-DfsReplicationGroup, which requires an explicit source,
        destination, and duration); non-dry-run calls require ``confirm`` to
        equal ``group_name`` exactly.

        Args:
            group_name: Replication group name to force-sync. Non-dry-run calls
                require ``confirm`` to equal this value exactly.
            source_computer: Sending member computer name.
            destination_computer: Receiving member computer name.
            duration_minutes: How long the schedule override lasts.
            server: Target server to execute on; defaults to
                config.settings.default_server.
            dry_run: When True (default), returns the planned invocation only.
            confirm: Must equal ``group_name`` to allow a non-dry-run call.

        Returns:
            Envelope with the planned or executed cmdlet result, or a blocked
            envelope if confirm does not match.
        """
        target = _dfs_target(server)
        params = {
            "GroupName": group_name,
            "SourceComputerName": source_computer,
            "DestinationComputerName": destination_computer,
            "DurationInMinutes": max(1, duration_minutes),
        }
        return plan_or_run(target, "Sync-DfsReplicationGroup", params, dry_run)

    @write_tool(mcp, "dfs")
    def dfsr_force_poll(member: str, dry_run: bool = True) -> dict:
        """Make one member re-read DFSR config from AD immediately (Update-DfsrConfigurationFromAD), instead of waiting for its next poll.

        Args:
            member: FQDN of the replication member to poll; the PSRP session
                opens directly on this member (no double-hop).
            dry_run: When True (default), returns the planned invocation only.

        Returns:
            Envelope with the planned or executed cmdlet result.
        """
        return plan_or_run(member, "Update-DfsrConfigurationFromAD", {}, dry_run)
