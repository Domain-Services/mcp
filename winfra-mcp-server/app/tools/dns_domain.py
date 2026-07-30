"""DNS namespace tools (live-domain, PSRP-backed).

Domain DCs double as DNS servers (Windows Server 2016+, ``DnsServer`` module).
Reads are side-effect free and degrade gracefully across multi-DC fan-out.
Writes are gated per ``docs/CONTRACT.md`` and always single-target.
"""

from __future__ import annotations

from typing import Literal

from app import config
from app.remoting import (
    allow_cmdlets,
    as_list,
    envelope,
    fan_out,
    list_domain_controllers,
    paginate,
    plan_or_run,
    register_script,
    run_cmdlet,
    run_script,
    write_tool,
)
from app.remoting.errors import ErrorCode, RemotingError

allow_cmdlets(
    {
        "Get-DnsServerSetting",
        "Get-DnsServerZone",
        "Get-DnsServerResourceRecord",
        "Get-DnsServerForwarder",
        "Get-DnsServerZoneAging",
        "Get-DnsServerScavenging",
        "Get-DnsServerZoneDelegation",
        "Get-DnsServerRecursion",
        "Get-DnsServerRootHint",
        "Get-DnsServerDiagnostics",
        "Add-DnsServerResourceRecordA",
        "Add-DnsServerResourceRecordAAAA",
        "Add-DnsServerResourceRecordCName",
        "Add-DnsServerResourceRecordPtr",
        "Add-DnsServerResourceRecord",
        "Remove-DnsServerResourceRecord",
        "Add-DnsServerPrimaryZone",
        "Set-DnsServerForwarder",
        "Add-DnsServerConditionalForwarderZone",
        "Set-DnsServerScavenging",
        "Set-DnsServerZoneAging",
        "Clear-DnsServerCache",
    }
)

# record_type -> whitelisted Add- cmdlet (dns_add_record)
_ADD_RECORD_CMDLETS = {
    "A": "Add-DnsServerResourceRecordA",
    "AAAA": "Add-DnsServerResourceRecordAAAA",
    "CName": "Add-DnsServerResourceRecordCName",
    "Ptr": "Add-DnsServerResourceRecordPtr",
    "Txt": "Add-DnsServerResourceRecord",  # -Txt switch, no dedicated cmdlet on 2016+
}

# ---------------------------------------------------------------------------
# Registered scripts (fixed body, params travel protocol-level)
# ---------------------------------------------------------------------------

# dns_conditional_forwarder_health: resolve a probe name through a specific
# conditional-forwarder zone on the local (fan-out target) DC.
register_script(
    "dns_cfwd_health_probe",
    """
param([string]$ZoneName, [string]$ProbeName)
$result = [ordered]@{ zone = $ZoneName; probe = $ProbeName; healthy = $false; error = $null }
try {
    Resolve-DnsName -Name $ProbeName -Server localhost -ErrorAction Stop | Out-Null
    $result.healthy = $true
} catch {
    $result.error = $_.Exception.Message
}
$result | ConvertTo-Json -Depth 4 -Compress
""",
)

# dns_query_record: resolve a name/type against a specific DNS server.
register_script(
    "dns_resolve_record",
    """
param([string]$Name, [string]$RRType)
try {
    Resolve-DnsName -Name $Name -Type $RRType -Server localhost -ErrorAction Stop |
        ConvertTo-Json -Depth 4 -Compress
} catch {
    [ordered]@{ error = $_.Exception.Message } | ConvertTo-Json -Depth 2 -Compress
}
""",
)

# dns_update_record: documented pattern is Get-DnsServerResourceRecord then
# mutate the returned object's RecordData in place and Set-DnsServerResourceRecord
# with -NewInputObject/-OldInputObject. That round-trip needs live .NET record
# objects, which don't survive a PSRP hop as plain data. This registered script
# does the get/modify/set entirely server-side so no object crosses the wire.
register_script(
    "dns_update_record_script",
    """
param([string]$ZoneName, [string]$Name, [string]$RRType, [string]$NewData, [uint32]$NewTtlSeconds)
try {
    $old = Get-DnsServerResourceRecord -ZoneName $ZoneName -Name $Name -RRType $RRType -ErrorAction Stop
    $new = $old.Clone()
    switch ($RRType) {
        "A"     { $new.RecordData.IPv4Address = $NewData }
        "AAAA"  { $new.RecordData.IPv6Address = $NewData }
        "CName" { $new.RecordData.HostNameAlias = $NewData }
        "Txt"   { $new.RecordData.DescriptiveText = $NewData }
        default { throw "Unsupported RRType for update: $RRType" }
    }
    if ($NewTtlSeconds -gt 0) { $new.TimeToLive = [TimeSpan]::FromSeconds($NewTtlSeconds) }
    Set-DnsServerResourceRecord -ZoneName $ZoneName -OldInputObject $old -NewInputObject $new -ErrorAction Stop
    [ordered]@{ updated = $true; zone = $ZoneName; name = $Name } | ConvertTo-Json -Depth 3 -Compress
} catch {
    [ordered]@{ updated = $false; error = $_.Exception.Message } | ConvertTo-Json -Depth 3 -Compress
}
""",
)


def _target(server: str) -> str:
    return server or config.settings.default_server


def _timespan(hours: int, minutes: int = 0, seconds: int = 0) -> str:
    """Format a duration as a .NET TimeSpan-safe "d.hh:mm:ss" string.

    A plain "H:MM:SS" is misparsed by [TimeSpan] once H > 23 (leading field
    is DAYS, not hours), e.g. [TimeSpan]"168:00:00" == 168 days, not 168 hours.
    """
    days, hours = divmod(hours, 24)
    return f"{days}.{hours:02d}:{minutes:02d}:{seconds:02d}"


# dns_resolution_path: every input the DNS resolution decision needs, in ONE
# round-trip. The pieces existed as separate tools, but answering "how does this
# server reach X" meant six calls plus longest-suffix matching done by the model.
# dns_root_hints: Get-DnsServerRootHint returns NameServer/IPAddress as nested CIM
# objects. run_cmdlet only strips Cim* at the TOP level, so those nested CimClass /
# CimInstanceProperties / CimSystemProperties trees survived: 13 root hints measured
# at 36,056 bytes (~9,014 tokens) to convey 13 names and 13 addresses. Project the
# two fields that matter, server-side.
# dns_list_records: measured 31,564 bytes for TWENTY records because RecordData is
# a nested CIM object (run_cmdlet only strips Cim* at the top level) — the actual
# value sits under CimClass/CimInstanceProperties. Also pushes rr_type/name down to
# the DC instead of filtering in Python after fetching the whole zone.
# dns_get_zone: was two round trips AND pulled EVERY zone to find one
# (Get-DnsServerZone with no -Name, then next(...) in Python), with the SOA's
# RecordData arriving as a nested CIM object. One script, one round trip,
# zone fetched by name on the server.
# dns_delegations: NameServer/IPAddress arrive as nested CIM objects (top-level
# Cim* stripping misses them) — measured 6,138 B with 27 CIM keys for a handful
# of delegations. Project the child zone, its name servers and their addresses.
register_script(
    "dns_delegations_projected",
    """
param([string]$ZoneName)
@(Get-DnsServerZoneDelegation -ZoneName $ZoneName -ErrorAction SilentlyContinue | ForEach-Object {
    [pscustomobject]@{
        childZone   = $_.ChildZoneName
        nameServers = @($_.NameServer.RecordData | ForEach-Object { [string]$_.NameServer } | Where-Object { $_ })
        addresses   = @($_.IPAddress.RecordData | ForEach-Object {
            if ($_.IPv4Address) { $_.IPv4Address.IPAddressToString }
            elseif ($_.IPv6Address) { $_.IPv6Address.IPAddressToString }
        } | Where-Object { $_ })
    }
}) | ConvertTo-Json -Depth 3 -Compress
""",
)

register_script(
    "dns_zone_detail",
    """
param([string]$ZoneName)
# No try/catch here on purpose: this used to swallow EVERY Get-DnsServerZone
# failure (access denied, service down, timeout, genuine not-found -- all of
# them) into a bare $zone = $null, which the caller then reported as NotFound
# regardless of what actually went wrong. Let it throw; run_script's own
# classify_ps_error() sorts a real "zone not found" message from an
# operational failure, and dns_get_zone already handles RemotingError.
$zone = Get-DnsServerZone -Name $ZoneName -ErrorAction Stop
$soa = $null
if ($zone) {
    $rec = @(Get-DnsServerResourceRecord -ZoneName $ZoneName -RRType Soa -ErrorAction SilentlyContinue)[0]
    if ($rec) {
        $d = $rec.RecordData
        $soa = [pscustomobject]@{
            primaryServer     = [string]$d.PrimaryServer
            responsiblePerson = [string]$d.ResponsiblePerson
            serialNumber      = $d.SerialNumber
            refreshInterval   = [string]$d.RefreshInterval
            retryDelay        = [string]$d.RetryDelay
            expireLimit       = [string]$d.ExpireLimit
            minimumTimeToLive = [string]$d.MinimumTimeToLive
        }
    }
}
[pscustomobject]@{
    zone = if ($zone) { [pscustomobject]@{
        zoneName        = $zone.ZoneName
        zoneType        = [string]$zone.ZoneType
        isDsIntegrated  = [bool]$zone.IsDsIntegrated
        isReverse       = [bool]$zone.IsReverseLookupZone
        isSigned        = [bool]$zone.IsSigned
        dynamicUpdate   = [string]$zone.DynamicUpdate
        replicationScope = [string]$zone.ReplicationScope
        masterServers   = @($zone.MasterServers | ForEach-Object { $_.IPAddressToString } | Where-Object { $_ })
    } } else { $null }
    soa = $soa
} | ConvertTo-Json -Depth 4 -Compress
""",
)

register_script(
    "dns_records_projected",
    """
param([string]$ZoneName, [string]$RRType, [string]$NameFilter)
$p = @{ ZoneName = $ZoneName }
if ($RRType) { $p.RRType = $RRType }
if ($NameFilter) { $p.Name = $NameFilter }
# -ErrorAction Stop, not SilentlyContinue: a missing zone / access-denied /
# service-unavailable failure used to be swallowed into an empty @(), which
# dns_list_records then reported as "this zone has zero records" -- an error
# disguised as an empty success. Get-DnsServerResourceRecord still returns an
# empty collection with NO error for a genuine zero-match filter, so Stop does
# not affect that legitimate case; it only turns real failures terminating so
# they propagate as a classified RemotingError.
@(Get-DnsServerResourceRecord @p -ErrorAction Stop | ForEach-Object {
    $d = $_.RecordData
    # RecordData's payload property differs per record type; take whichever exists.
    $value = $null
    foreach ($prop in 'IPv4Address','IPv6Address','HostNameAlias','NameServer',
                      'MailExchange','PtrDomainName','DomainName','DescriptiveText',
                      'PrimaryServer','StringData') {
        if ($d -and $null -ne $d.$prop) {
            $v = $d.$prop
            $value = if ($v.IPAddressToString) { $v.IPAddressToString } else { [string]$v }
            break
        }
    }
    [pscustomobject]@{
        name = $_.HostName
        type = [string]$_.RecordType
        ttl  = if ($_.TimeToLive) { [string]$_.TimeToLive } else { $null }
        data = $value
    }
}) | ConvertTo-Json -Depth 3 -Compress
""",
)

register_script(
    "dns_root_hints_projected",
    """
@(Get-DnsServerRootHint -ErrorAction SilentlyContinue | ForEach-Object {
    [pscustomobject]@{
        nameServer = $_.NameServer.RecordData.NameServer
        addresses  = @(
            $_.IPAddress | ForEach-Object {
                if ($_.RecordData.IPv4Address) { $_.RecordData.IPv4Address.IPAddressToString }
                elseif ($_.RecordData.IPv6Address) { $_.RecordData.IPv6Address.IPAddressToString }
            } | Where-Object { $_ }
        )
    }
}) | ConvertTo-Json -Depth 3 -Compress
""",
)

register_script(
    "dns_resolution_inputs",
    """
$zones = @(Get-DnsServerZone -ErrorAction SilentlyContinue | ForEach-Object {
    [pscustomobject]@{
        name = $_.ZoneName
        type = [string]$_.ZoneType
        isDsIntegrated = [bool]$_.IsDsIntegrated
        isReverse = [bool]$_.IsReverseLookupZone
        forwarders = @($_.MasterServers | ForEach-Object { $_.IPAddressToString })
    }
})
$fwd = $null
try { $fwd = Get-DnsServerForwarder -ErrorAction Stop } catch { $fwd = $null }
$rec = $null
try { $rec = Get-DnsServerRecursion -ErrorAction Stop } catch { $rec = $null }
$hints = 0
try { $hints = @(Get-DnsServerRootHint -ErrorAction Stop).Count } catch { $hints = 0 }
[pscustomobject]@{
    zones = $zones
    serverForwarders = if ($fwd) { @($fwd.IPAddress | ForEach-Object { $_.IPAddressToString }) } else { @() }
    forwarderTimeout = if ($fwd) { $fwd.Timeout } else { $null }
    useRootHintsIfNoForwarder = if ($fwd) { [bool]$fwd.UseRootHint } else { $true }
    recursionEnabled = if ($rec) { [bool]$rec.Enable } else { $null }
    rootHintCount = $hints
} | ConvertTo-Json -Depth 5 -Compress
""",
)


def _resolution_path(name: str, inputs: dict) -> dict:
    """Decide how this DNS server would resolve *name*. Pure function, no I/O.

    Order matters and mirrors the Windows DNS resolver: an authoritative zone
    wins over a stub, a stub over a conditional forwarder, a conditional
    forwarder over the server-level forwarders, and root hints are the last
    resort — and only if recursion is on.
    """
    def _as_list(v):
        # ConvertTo-Json collapses a one-element collection to a scalar, so a
        # single forwarder arrives as the string "10.2.192.2" and joining it
        # iterates characters ("1, 0, ., 2, ..."). Seen live.
        if v is None:
            return []
        return v if isinstance(v, list) else [v]

    target = (name or "").strip().rstrip(".").lower()
    zones = _as_list(inputs.get("zones"))

    def suffix_match(zone_name: str) -> bool:
        z = (zone_name or "").rstrip(".").lower()
        return bool(z) and (target == z or target.endswith("." + z))

    # Longest suffix wins, exactly as the server picks the most specific zone.
    matches = sorted(
        (z for z in zones if suffix_match(z.get("name", ""))),
        key=lambda z: len(z.get("name", "")), reverse=True,
    )
    steps = []
    best = matches[0] if matches else None
    ztype = (best or {}).get("type", "").lower()

    if best and ztype in ("primary", "secondary"):
        steps.append({"step": "authoritative-zone", "zone": best["name"],
                      "detail": f"This server is authoritative for {best['name']} "
                                f"({best['type']}); it answers from local zone data."})
        return {"query": name, "authoritative": True, "path": steps,
                "resolvedBy": "local zone", "matchedZone": best["name"]}

    if best and ztype == "stub":
        steps.append({"step": "stub-zone", "zone": best["name"],
                      "targets": _as_list(best.get("forwarders")),
                      "detail": f"Stub zone {best['name']} - the server queries that "
                                f"zone's name servers directly."})
        return {"query": name, "authoritative": False, "path": steps,
                "resolvedBy": "stub zone", "matchedZone": best["name"]}

    if best and ztype == "forwarder":
        steps.append({"step": "conditional-forwarder", "zone": best["name"],
                      "targets": _as_list(best.get("forwarders")),
                      "detail": f"Conditional forwarder for {best['name']} - the query is "
                                f"forwarded to {', '.join(_as_list(best.get('forwarders'))) or '(no targets configured)'}."})
        return {"query": name, "authoritative": False, "path": steps,
                "resolvedBy": "conditional forwarder", "matchedZone": best["name"],
                "forwardedTo": _as_list(best.get("forwarders"))}

    if inputs.get("recursionEnabled") is False:
        steps.append({"step": "refused", "detail": "No matching zone and recursion is "
                                                   "DISABLED - the server refuses this query."})
        return {"query": name, "authoritative": False, "path": steps, "resolvedBy": "nothing (refused)"}

    server_fwd = _as_list(inputs.get("serverForwarders"))
    if server_fwd:
        steps.append({"step": "server-forwarder", "targets": server_fwd,
                      "detail": f"No zone matches; forwarded to the server-level "
                                f"forwarders {', '.join(server_fwd)}."})
        if inputs.get("useRootHintsIfNoForwarder"):
            steps.append({"step": "root-hints-fallback",
                          "detail": f"If the forwarders do not answer, the server falls back to "
                                    f"{inputs.get('rootHintCount', 0)} root hints."})
        return {"query": name, "authoritative": False, "path": steps,
                "resolvedBy": "server forwarders", "forwardedTo": server_fwd}

    steps.append({"step": "root-hints",
                  "detail": f"No zone and no forwarders; the server recurses from "
                            f"{inputs.get('rootHintCount', 0)} root hints."})
    return {"query": name, "authoritative": False, "path": steps, "resolvedBy": "root hints"}


def register_dns_domain_tools(mcp):
    """Register read-only DNS tools."""

    @mcp.tool()
    def dns_resolution_path(name: str, server: str = "") -> dict:
        """Explain HOW this DNS server would resolve a name — the full flow.

        Use this for "how do I get to X", "why does X resolve to the wrong
        place", "which forwarder handles X", "is X served locally or forwarded".
        It resolves the decision the server actually makes, in precedence order:
        authoritative zone > stub zone > conditional forwarder > server-level
        forwarders > root hints (and refuses if recursion is disabled).

        This is ONE call. Do not try to assemble the answer yourself from
        dns_list_zones + dns_list_conditional_forwarders + dns_list_forwarders —
        the matching is longest-suffix and the precedence order is easy to get
        wrong.

        Args:
            name: The DNS name being looked up, e.g. "app.partner.example.com".
            server: DNS server to reason about; defaults to AD_DEFAULT_SERVER.

        Returns:
            Envelope whose data is {query, authoritative, resolvedBy, path[...]},
            where path is the ordered list of steps with the targets involved.
            NOTE: this reports CONFIGURATION, not a live lookup — pair it with
            dns_query_record to see what the name actually resolves to.
        """
        tgt = _target(server)
        try:
            inputs = run_script(tgt, "dns_resolution_inputs")
        except RemotingError as exc:
            return envelope(data=None, target_server=tgt, errors=[exc.to_dict()])
        return envelope(data=_resolution_path(name, inputs or {}), target_server=tgt)

    @mcp.tool()
    def dns_list_servers() -> dict:
        """List the domain's DNS servers (DCs) with a basic reachability probe.

        Returns:
            Envelope whose data is a list of {"server", "reachable"} entries.
            Unreachable hosts also get a structured entry in errors.
        """
        dcs = list_domain_controllers()

        def probe(dc: str):
            # Reachability only: -All returns the entire settings blob (measured
            # 2,617 bytes on the lab DC) to derive one boolean. The default
            # projection is a fraction of that and answers the same question.
            settings = run_cmdlet(dc, "Get-DnsServerSetting")
            return {"server": dc, "reachable": True,
                    "version": (settings or {}).get("MajorVersion")}

        results, errors = fan_out(dcs, probe)
        data = list(results.values())
        return envelope(data=data, target_server=dcs, errors=errors)

    @mcp.tool()
    def dns_list_zones(
        server: str = "",
        zone_type: Literal["", "Primary", "Secondary", "Stub", "Forwarder"] = "",
        limit: int = 0,
        offset: int = 0,
    ) -> dict:
        """List DNS zones on a server, optionally of one type.

        zone_type="Stub" lists stub zones; "Forwarder" lists conditional
        forwarders. Both replace the former dns_stub_zones and
        dns_list_conditional_forwarders tools.

        Args:
            server: Target DNS server; defaults to config.settings.default_server.
            zone_type: Restrict to one ZoneType; empty returns all zones.
            limit: Max rows to return (0 = server default).
            offset: Row offset for pagination.

        Returns:
            Envelope with paged zone list. An empty list for a given zone_type
            means none are configured — that is an answer, not a failure.
        """
        target = _target(server)
        try:
            data = as_list(run_cmdlet(target, "Get-DnsServerZone"))
        except RemotingError as exc:
            return envelope(data=[], target_server=target, errors=[exc.to_dict()])
        if zone_type:
            # Filtered in Python deliberately: verified on Server 2022 that
            # Get-DnsServerZone has NO -Type parameter, so there is no server-side
            # filter to push this down to. The audit proposal claimed otherwise.
            data = [z for z in data if z.get("ZoneType") == zone_type]
        _all = data
        page, truncated = paginate(_all, limit or None, offset)
        total = len(_all)
        return envelope(data=page, target_server=target, truncated=truncated, total=total)

    @mcp.tool()
    def dns_get_zone(zone_name: str, server: str = "") -> dict:
        """Get one zone's detail plus its SOA record.

        Args:
            zone_name: Zone to inspect.
            server: Target DNS server; defaults to config.settings.default_server.

        Returns:
            Envelope with {"zone", "soa"}.
        """
        target = _target(server)
        errors = []
        try:
            data = run_script(target, "dns_zone_detail", {"ZoneName": zone_name}) or {}
        except RemotingError as exc:
            return envelope(data={"zone": None, "soa": None}, target_server=target,
                            errors=[exc.to_dict()])
        if not data.get("zone"):
            errors.append({"server": target, "code": ErrorCode.NOT_FOUND.value,
                           "message": f"Zone not found: {zone_name}"})
        return envelope(data={"zone": data.get("zone"), "soa": data.get("soa")},
                        target_server=target, errors=errors)

    @mcp.tool()
    def dns_list_records(
        zone_name: str,
        server: str = "",
        rr_type: str = "",
        name_contains: str = "",
        limit: int = 0,
        offset: int = 0,
    ) -> dict:
        """List resource records in a zone as {name, type, ttl, data}.

        rr_type and name_contains are pushed DOWN to the DNS server, so a large
        zone is filtered before it crosses the wire rather than after.

        Args:
            zone_name: Zone to list records from.
            server: Target DNS server; defaults to config.settings.default_server.
            rr_type: Record-type filter applied server-side (e.g. "A", "CName").
            name_contains: Record-name filter applied server-side. This is an
                exact/wildcard record name, not a substring scan.
            limit: Max rows to return (0 = server default).
            offset: Row offset for pagination.

        Returns:
            Envelope with paged records. ``data`` holds the record's value
            (address, alias, mail exchanger, ...) already extracted from
            RecordData.
        """
        target = _target(server)
        try:
            data = as_list(run_script(target, "dns_records_projected", {
                "ZoneName": zone_name, "RRType": rr_type, "NameFilter": name_contains,
            }))
        except RemotingError as exc:
            return envelope(data=[], target_server=target, errors=[exc.to_dict()])
        _all = data
        page, truncated = paginate(_all, limit or None, offset)
        total = len(_all)
        return envelope(data=page, target_server=target, truncated=truncated, total=total)

    @mcp.tool()
    def dns_query_record(name: str, rr_type: str = "A", server: str = "") -> dict:
        """Resolve a name against a specific DNS server (Resolve-DnsName).

        Args:
            name: Name to resolve.
            rr_type: Record type to query (default "A").
            server: Target DNS server; defaults to config.settings.default_server.

        Returns:
            Envelope with the resolution result.
        """
        target = _target(server)
        try:
            data = run_script(target, "dns_resolve_record", {"Name": name, "RRType": rr_type})
        except RemotingError as exc:
            return envelope(data=None, target_server=target, errors=[exc.to_dict()])
        return envelope(data=data, target_server=target)

    @mcp.tool()
    def dns_list_forwarders(server: str = "") -> dict:
        """List configured DNS forwarders.

        Args:
            server: Target DNS server; defaults to config.settings.default_server.

        Returns:
            Envelope with forwarder configuration.
        """
        target = _target(server)
        try:
            data = run_cmdlet(target, "Get-DnsServerForwarder")
        except RemotingError as exc:
            return envelope(data=None, target_server=target, errors=[exc.to_dict()])
        return envelope(data=data, target_server=target)

    @mcp.tool()
    def dns_root_hints(server: str = "") -> dict:
        """List the DNS server's configured root hints.

        Args:
            server: Target DNS server; defaults to config.settings.default_server.

        Returns:
            Envelope with the root hint list.
        """
        target = _target(server)
        try:
            data = run_script(target, "dns_root_hints_projected")
        except RemotingError as exc:
            return envelope(data=None, target_server=target, errors=[exc.to_dict()])
        rows = as_list(data)
        return envelope(data=rows, target_server=target, total=len(rows))

    @mcp.tool()
    def dns_server_diagnostics(server: str = "") -> dict:
        """Get the DNS server's debug/analytic logging diagnostics state.

        Args:
            server: Target DNS server; defaults to config.settings.default_server.

        Returns:
            Envelope with the diagnostics configuration.
        """
        target = _target(server)
        try:
            data = run_cmdlet(target, "Get-DnsServerDiagnostics")
        except RemotingError as exc:
            return envelope(data=None, target_server=target, errors=[exc.to_dict()])
        return envelope(data=data, target_server=target)

    @mcp.tool()
    def dns_conditional_forwarder_health(zone_name: str, probe_name: str) -> dict:
        """Test resolution through a conditional-forwarder zone from every DC.

        Args:
            zone_name: Conditional-forwarder zone name.
            probe_name: Name to resolve through the forwarder from each DC.

        Returns:
            Envelope whose data maps DC -> {"zone", "probe", "healthy", "error"}.
            Unreachable DCs are surfaced in errors instead of failing the call.
        """
        dcs = list_domain_controllers()
        results, errors = fan_out(
            dcs, lambda dc: run_script(dc, "dns_cfwd_health_probe", {"ZoneName": zone_name, "ProbeName": probe_name})
        )
        return envelope(data=results, target_server=dcs, errors=errors)

    @mcp.tool()
    def dns_zone_aging_scavenging(zone_name: str = "", server: str = "") -> dict:
        """Get zone aging settings (per zone, or all zones) plus server scavenging state.

        Args:
            zone_name: Optional single zone; empty means all zones.
            server: Target DNS server; defaults to config.settings.default_server.

        Returns:
            Envelope with {"aging": [...], "scavenging": {...}}.
        """
        target = _target(server)
        errors = []
        aging = []
        scavenging = None
        try:
            params = {"ZoneName": zone_name} if zone_name else {}
            aging = as_list(run_cmdlet(target, "Get-DnsServerZoneAging", params))
        except RemotingError as exc:
            errors.append(exc.to_dict())
        try:
            scavenging = run_cmdlet(target, "Get-DnsServerScavenging")
        except RemotingError as exc:
            errors.append(exc.to_dict())
        return envelope(data={"aging": aging, "scavenging": scavenging}, target_server=target, errors=errors)

    @mcp.tool()
    def dns_zone_transfer_settings(zone_name: str, server: str = "") -> dict:
        """Get zone transfer settings (SecureSecondaries, SecondaryServers, Notify).

        Args:
            zone_name: Zone to inspect.
            server: Target DNS server; defaults to config.settings.default_server.

        Returns:
            Envelope with the zone's transfer-related fields.
        """
        target = _target(server)
        try:
            # Was: fetch EVERY zone, then pick one in Python. -Name filters on the server.
            zones = as_list(run_cmdlet(target, "Get-DnsServerZone", {"Name": zone_name}))
        except RemotingError as exc:
            if "not found" in str(exc).lower() or "does not exist" in str(exc).lower():
                return envelope(data=None, target_server=target, errors=[
                    {"server": target, "code": ErrorCode.NOT_FOUND.value,
                     "message": f"Zone not found: {zone_name}"}])
            return envelope(data=None, target_server=target, errors=[exc.to_dict()])
        zone = next((z for z in zones if z.get("ZoneName") == zone_name), None)
        if zone is None:
            return envelope(
                data=None,
                target_server=target,
                errors=[{"server": target, "code": ErrorCode.NOT_FOUND.value,
                          "message": f"Zone not found: {zone_name}"}],
            )
        data = {
            "ZoneName": zone.get("ZoneName"),
            "SecureSecondaries": zone.get("SecureSecondaries"),
            "SecondaryServers": zone.get("SecondaryServers"),
            "Notify": zone.get("Notify"),
        }
        return envelope(data=data, target_server=target)

    @mcp.tool()
    def dns_delegations(zone_name: str, server: str = "") -> dict:
        """List zone delegations.

        Args:
            zone_name: Parent zone to inspect for delegations.
            server: Target DNS server; defaults to config.settings.default_server.

        Returns:
            Envelope with the delegation list.
        """
        target = _target(server)
        try:
            data = as_list(run_script(target, "dns_delegations_projected", {"ZoneName": zone_name}))
        except RemotingError as exc:
            return envelope(data=[], target_server=target, errors=[exc.to_dict()])
        return envelope(data=data, target_server=target)

    @mcp.tool()
    def dns_server_settings(server: str = "") -> dict:
        """Get server-level DNS settings and recursion configuration.

        Args:
            server: Target DNS server; defaults to config.settings.default_server.

        Returns:
            Envelope with {"settings", "recursion"}.
        """
        target = _target(server)
        errors = []
        settings_data = None
        recursion = None
        try:
            settings_data = run_cmdlet(target, "Get-DnsServerSetting", {"All": True})
        except RemotingError as exc:
            errors.append(exc.to_dict())
        try:
            recursion = run_cmdlet(target, "Get-DnsServerRecursion")
        except RemotingError as exc:
            errors.append(exc.to_dict())
        return envelope(data={"settings": settings_data, "recursion": recursion}, target_server=target, errors=errors)

    @mcp.tool()
    def dns_zone_serial_drift(zone_name: str = "") -> dict:
        """Report a zone's SOA serial across all DCs and flag drift.

        Args:
            zone_name: Zone to check; empty means all primary zones (per-DC).

        Returns:
            Envelope whose data is {"per_server": {...}, "drift": {...}} where
            drift is computed per zone as max(serial) - min(serial) across
            responding DCs; unreachable/failing DCs land in errors.
        """
        dcs = list_domain_controllers()

        def collect(dc: str):
            if zone_name:
                zones = [zone_name]
            else:
                zones = [
                    z.get("ZoneName")
                    for z in as_list(run_cmdlet(dc, "Get-DnsServerZone"))
                    if z.get("ZoneType") == "Primary"
                ]
            out = {}
            for z in zones:
                soa_records = as_list(
                    run_cmdlet(dc, "Get-DnsServerResourceRecord", {"ZoneName": z, "RRType": "Soa"})
                )
                if soa_records:
                    record_data = soa_records[0].get("RecordData", {})
                    out[z] = record_data.get("SerialNumber")
            return out

        results, errors = fan_out(dcs, collect)

        drift: dict[str, dict] = {}
        all_zones = {z for per_dc in results.values() for z in per_dc}
        for z in all_zones:
            per_zone_serials = {dc: per_dc[z] for dc, per_dc in results.items() if z in per_dc}
            values = [v for v in per_zone_serials.values() if v is not None]
            if not values:
                continue
            drift[z] = {
                "serials": per_zone_serials,
                "min": min(values),
                "max": max(values),
                "drift": max(values) - min(values),
                "outliers": [dc for dc, v in per_zone_serials.items() if v != max(values)],
            }

        return envelope(data={"per_server": results, "drift": drift}, target_server=dcs, errors=errors)


def register_dns_domain_write_tools(mcp):
    """Register gated DNS write tools (invisible when the dns write gate is closed)."""

    @write_tool(mcp, "dns")
    def dns_add_record(
        zone_name: str,
        name: str,
        record_type: str,
        data: str,
        ttl_seconds: int = 3600,
        server: str = "",
        dry_run: bool = True,
    ) -> dict:
        """Add a DNS resource record.

        Args:
            zone_name: Target zone.
            name: Record host name.
            record_type: One of "A", "AAAA", "CName", "Ptr", "Txt".
            data: Record data (IP address, target name, or text per type).
            ttl_seconds: Record TTL in seconds.
            server: Target DNS server; defaults to config.settings.default_server.
            dry_run: When True (default), only returns the planned invocation.

        Returns:
            Envelope with the planned or executed cmdlet call.
        """
        target = _target(server)
        cmdlet = _ADD_RECORD_CMDLETS.get(record_type)
        if cmdlet is None:
            return envelope(
                data=None,
                target_server=target,
                errors=[{
                    "server": target,
                    "code": ErrorCode.UNSUPPORTED.value,
                    "message": f"Unsupported record_type: {record_type!r}. Supported: "
                               f"{sorted(_ADD_RECORD_CMDLETS)}",
                }],
            )
        hours, remainder = divmod(max(0, ttl_seconds), 3600)
        minutes, seconds = divmod(remainder, 60)
        params = {"ZoneName": zone_name, "Name": name, "TimeToLive": _timespan(hours, minutes, seconds)}
        type_field = {
            "A": ("IPv4Address", data),
            "AAAA": ("IPv6Address", data),
            "CName": ("HostNameAlias", data),
            "Ptr": ("PtrDomainName", data),
            "Txt": ("DescriptiveText", data),
        }[record_type]
        params[type_field[0]] = type_field[1]
        if record_type == "Txt":
            params["Txt"] = True
        return plan_or_run(target, cmdlet, params, dry_run)

    @write_tool(mcp, "dns")
    def dns_update_record(
        zone_name: str,
        name: str,
        record_type: str,
        new_data: str,
        new_ttl_seconds: int = 0,
        server: str = "",
        dry_run: bool = True,
    ) -> dict:
        """Update an existing DNS resource record's data and/or TTL.

        Limitation: the documented Get-/Set-DnsServerResourceRecord pattern
        mutates a live .NET record object, which cannot cross a PSRP hop as
        plain data. This runs a fixed, registered server-side script
        (dns_update_record_script) that performs the get/clone/modify/set
        entirely on the target DC. Supported record_type: A, AAAA, CName, Txt.

        Args:
            zone_name: Zone containing the record.
            name: Record host name.
            record_type: One of "A", "AAAA", "CName", "Txt".
            new_data: New record data.
            new_ttl_seconds: New TTL in seconds (0 = leave unchanged).
            server: Target DNS server; defaults to config.settings.default_server.
            dry_run: When True (default), only returns the planned invocation.

        Returns:
            Envelope with the planned or executed update.
        """
        target = _target(server)
        if record_type not in {"A", "AAAA", "CName", "Txt"}:
            return envelope(
                data=None,
                target_server=target,
                errors=[{
                    "server": target,
                    "code": ErrorCode.UNSUPPORTED.value,
                    "message": f"Unsupported record_type for update: {record_type!r}",
                }],
            )
        params = {
            "ZoneName": zone_name,
            "Name": name,
            "RRType": record_type,
            "NewData": new_data,
            "NewTtlSeconds": new_ttl_seconds,
        }
        if dry_run:
            return envelope(
                data={"dry_run": True, "script": "dns_update_record_script", "parameters": params},
                target_server=target,
            )
        result = run_script(target, "dns_update_record_script", params)
        return envelope(data={"dry_run": False, "script": "dns_update_record_script", "result": result},
                         target_server=target)

    @write_tool(mcp, "dns", destructive_target="name")
    def dns_remove_record(
        zone_name: str,
        name: str,
        record_type: str,
        server: str = "",
        dry_run: bool = True,
        confirm: str = "",
    ) -> dict:
        """Remove a DNS resource record (destructive).

        Args:
            zone_name: Zone containing the record.
            name: Record host name; must equal ``confirm`` for a non-dry-run call.
            record_type: Record type (e.g. "A", "CName").
            server: Target DNS server; defaults to config.settings.default_server.
            dry_run: When True (default), only returns the planned invocation.
            confirm: Must equal ``name`` to allow a non-dry-run execution.

        Returns:
            Envelope with the planned or executed removal.
        """
        target = _target(server)
        params = {"ZoneName": zone_name, "Name": name, "RRType": record_type, "Force": True}
        return plan_or_run(target, "Remove-DnsServerResourceRecord", params, dry_run)

    @write_tool(mcp, "dns")
    def dns_create_zone(
        zone_name: str,
        replication_scope: str = "Domain",
        zone_file: str = "",
        server: str = "",
        dry_run: bool = True,
    ) -> dict:
        """Create a primary DNS zone.

        AD-integrated (-ReplicationScope) and file-backed (-ZoneFile) are
        mutually exclusive on Add-DnsServerPrimaryZone.

        Args:
            zone_name: Zone to create.
            replication_scope: AD-integration replication scope
                ("Forest", "Domain", or "Legacy"). Ignored when zone_file is set.
            zone_file: File-backed zone file name (e.g. "contoso.com.dns").
                When set (or replication_scope == "None"), creates a
                file-backed zone instead of an AD-integrated one.
            server: Target DNS server; defaults to config.settings.default_server.
            dry_run: When True (default), only returns the planned invocation.

        Returns:
            Envelope with the planned or executed zone creation.
        """
        target = _target(server)
        if zone_file or replication_scope == "None":
            params = {"Name": zone_name, "ZoneFile": zone_file or f"{zone_name}.dns"}
        elif replication_scope in ("Forest", "Domain", "Legacy"):
            params = {"Name": zone_name, "ReplicationScope": replication_scope}
        else:
            return envelope(
                data=None,
                target_server=target,
                errors=[{"server": target, "code": ErrorCode.UNSUPPORTED.value,
                          "message": f"Unsupported replication_scope: {replication_scope!r}. "
                                     f"Use 'Forest', 'Domain', 'Legacy', or set zone_file for a file-backed zone."}],
            )
        return plan_or_run(target, "Add-DnsServerPrimaryZone", params, dry_run)

    @write_tool(mcp, "dns")
    def dns_set_forwarders(
        ip_addresses: list[str],
        use_root_hint: bool = True,
        server: str = "",
        dry_run: bool = True,
    ) -> dict:
        """Set the server's DNS forwarders.

        Args:
            ip_addresses: Forwarder IP addresses, in order of preference.
            use_root_hint: Fall back to root hints if forwarders fail.
            server: Target DNS server; defaults to config.settings.default_server.
            dry_run: When True (default), only returns the planned invocation.

        Returns:
            Envelope with the planned or executed forwarder update.
        """
        target = _target(server)
        params = {"IPAddress": ip_addresses, "UseRootHint": use_root_hint}
        return plan_or_run(target, "Set-DnsServerForwarder", params, dry_run)

    @write_tool(mcp, "dns")
    def dns_set_conditional_forwarder(
        zone_name: str,
        master_servers: list[str],
        replication_scope: str = "Domain",
        server: str = "",
        dry_run: bool = True,
    ) -> dict:
        """Create a conditional-forwarder zone.

        Note: updating an existing conditional forwarder's master server list
        uses Set-DnsServerConditionalForwarderZone instead, which is only
        valid on the zone's master server. This tool only covers creation;
        flagging the update path as a follow-up rather than guessing at its
        exact parameter set.

        Args:
            zone_name: Conditional-forwarder zone name (the domain to forward).
            master_servers: IP addresses of the master DNS servers to forward to.
            replication_scope: AD-integration replication scope.
            server: Target DNS server; defaults to config.settings.default_server.
            dry_run: When True (default), only returns the planned invocation.

        Returns:
            Envelope with the planned or executed creation.
        """
        target = _target(server)
        params = {
            "Name": zone_name,
            "MasterServers": master_servers,
            "ReplicationScope": replication_scope,
        }
        return plan_or_run(target, "Add-DnsServerConditionalForwarderZone", params, dry_run)

    @write_tool(mcp, "dns")
    def dns_set_scavenging(
        scope: str,
        scavenging_state: bool = True,
        no_refresh_hours: int = 168,
        refresh_hours: int = 168,
        zone_name: str = "",
        server: str = "",
        dry_run: bool = True,
    ) -> dict:
        """Set scavenging: server-level (Set-DnsServerScavenging) or zone aging
        (Set-DnsServerZoneAging) depending on ``scope``.

        Args:
            scope: "server" or "zone".
            scavenging_state: Enable/disable scavenging (server scope only).
            no_refresh_hours: NoRefreshInterval in hours.
            refresh_hours: RefreshInterval in hours.
            zone_name: Required when scope == "zone".
            server: Target DNS server; defaults to config.settings.default_server.
            dry_run: When True (default), only returns the planned invocation.

        Returns:
            Envelope with the planned or executed scavenging update.
        """
        target = _target(server)
        if scope == "server":
            params = {
                "ScavengingState": scavenging_state,
                "NoRefreshInterval": _timespan(no_refresh_hours),
                "RefreshInterval": _timespan(refresh_hours),
            }
            return plan_or_run(target, "Set-DnsServerScavenging", params, dry_run)
        if scope == "zone":
            if not zone_name:
                return envelope(
                    data=None,
                    target_server=target,
                    errors=[{"server": target, "code": ErrorCode.UNSUPPORTED.value,
                              "message": "zone_name is required when scope == 'zone'"}],
                )
            params = {
                "ZoneName": zone_name,
                "Aging": scavenging_state,
                "NoRefreshInterval": _timespan(no_refresh_hours),
                "RefreshInterval": _timespan(refresh_hours),
            }
            return plan_or_run(target, "Set-DnsServerZoneAging", params, dry_run)
        return envelope(
            data=None,
            target_server=target,
            errors=[{"server": target, "code": ErrorCode.UNSUPPORTED.value,
                      "message": f"Unsupported scope: {scope!r}. Use 'server' or 'zone'."}],
        )

    @write_tool(mcp, "dns")
    def dns_clear_cache(server: str = "", dry_run: bool = True) -> dict:
        """Clear the DNS server's resolver cache.

        Non-data-loss but gated as a normal write since it affects a live server.

        Args:
            server: Target DNS server; defaults to config.settings.default_server.
            dry_run: When True (default), only returns the planned invocation.

        Returns:
            Envelope with the planned or executed cache clear.
        """
        target = _target(server)
        # Force suppresses the confirmation prompt (fails in a non-interactive runspace).
        return plan_or_run(target, "Clear-DnsServerCache", {"Force": True}, dry_run)
