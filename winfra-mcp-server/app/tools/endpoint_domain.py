"""Live endpoint tools: read diagnostics off any domain computer over PSRP.

Unlike the DC/DHCP/DNS/DFS namespaces (which target management servers), these
tools connect PSRP directly to the *target computer* by FQDN and pull data
through fixed registered scripts — event log, services, and a health snapshot.
Read-only: there is no cmdlet passthrough, so the same "no arbitrary remote
execution" guarantee as the rest of the server holds. Requires WinRM enabled on
the target and the PSRP account to have query rights there.
"""

from __future__ import annotations

import re
from typing import Literal

from app import config
from app.remoting import (
    ErrorCode,
    RemotingError,
    allow_cmdlets,
    as_list,
    envelope,
    fan_out,
    paginate,
    plan_or_run,
    register_script,
    run_cmdlet,
    run_command,
    run_script,
    write_tool,
)

# Same AD -Filter charset guard the ad_domain tools use — one definition, not two.
from app.tools.ad_domain import _check_name_filter

# Get-ADComputer enumerates targets for endpoint_collect; Restart-Service backs
# the gated restart tool (parameterized, not interpolated). Both idempotent.
allow_cmdlets({"Get-ADComputer", "Restart-Service"})


def _server(server: str) -> str:
    return server or config.settings.default_server


# ---------------------------------------------------------------------------
# Server-side read/write classification
# ---------------------------------------------------------------------------
# The read-vs-write decision for an arbitrary command lives HERE, in the server,
# never with the caller. endpoint_run (read tool, always on) accepts a command
# only if the server proves it read-only; everything else is refused and must go
# through the write-gated endpoint_exec. Default-deny: anything not provably a
# read is treated as a write.

# PowerShell verbs that only observe state (Get-Verb "Common"/"Diagnostic" reads).
_READ_VERBS = frozenset({
    "get", "measure", "test", "resolve", "find", "search", "select",
    "show", "compare", "read", "trace", "out", "format", "sort", "group",
    "where", "foreach", "convertto", "convertfrom",
})

_VERB_NOUN = re.compile(r"\b([A-Za-z]+)-([A-Za-z][A-Za-z0-9]*)")

# "format" is in _READ_VERBS for the display cmdlets only — Format-Volume wipes a
# disk and shares the verb, so the full name is checked, not just the prefix.
_FORMAT_READ = frozenset({
    "format-table", "format-list", "format-wide", "format-custom", "format-hex",
})

# Any of these means "not provably read-only" → classified as write, refused on
# the read path. Covers redirection, dynamic eval, process/service control, and
# provider writes that don't use a Verb-Noun cmdlet (reg/net/sc/cmd, .NET IO).
# ponytail: heuristic gate with a known ceiling — a hostile caller can still hide
# a write (e.g. `gc x.ps1 | iex`), which is why `iex`/redirection/`::`/`&` are all
# hard-denied here and true mutation stays behind the write gate + confirm. Tighten
# to a full PowerShell AST parse only if this proves too coarse in practice.
_DENY = re.compile(
    r"(>>?|\biex\b|invoke-expression|invoke-command|\bicm\b|start-process|\bsaps\b"
    r"|out-file|set-content|add-content|clear-content|tee-object"
    # A bare & is the call operator / cmd.exe chain — `dir&del x` had no space, so
    # the old `&\s` (whitespace required) let it through. Match any & that is not
    # part of `&&` (still denied) rather than only whitespace-followed ones.
    r"|&|\bnet\b|\bsc\b|\bpowershell\b|\brundll32\b"
    # Method calls on objects a Get-* returned mutate through read verbs:
    # (Get-Process x).Kill(), Get-Service s | %{ $_.Stop() }.
    r"|\.\s*[A-Za-z_][A-Za-z0-9_]*\s*\("
    # Property/index assignment on an expression or variable is a write with no
    # cmdlet: (Get-GPO -Guid x).GpoStatus = 'Disabled', $s.Status = 'x'. The old
    # classifier never saw it because it only inspected Verb-Noun pairs.
    r"|[)\]\w]\s*\.\s*[A-Za-z_][A-Za-z0-9_]*\s*=(?!=)"
    r"|\$[A-Za-z_][A-Za-z0-9_]*(\s*\.[A-Za-z_]\w*|\s*\[[^\]]*\])+\s*=(?!=))",
    re.IGNORECASE,
)

# Non-Verb-Noun aliases and console verbs that WRITE. The classifier proves a
# statement is read by finding read Verb-Noun pairs; these carry none, so without
# this a statement like `ri C:\x` (Remove-Item) or `spsv Spooler` (Stop-Service)
# next to one innocent `Get-Date` was declared read. Matched only at a statement
# start (see _classify_command) so `cp` inside a path can't trip it.
_WRITE_ALIASES = frozenset({
    "ri", "rm", "rd", "rmdir", "del", "erase", "rni", "ren", "move", "mi", "mv",
    "cpi", "copy", "cp", "ni", "mkdir", "md", "si", "sp", "spps", "spsv", "sasv",
    "kill", "stop", "start", "restart", "rwmi", "clv", "rv", "rp", "rbp", "sbp",
    "ac", "clc", "clhy", "epal", "epcsv", "sal", "nal", "mount", "saps", "spjb",
})

def _split_statements(command: str) -> list[str]:
    """Split into top-level statements on `;`, newline and `&&`/`||`.

    Depth-aware: a `;` inside a hashtable literal `@{N='x';E={...}}`, a script
    block, or a parenthesised sub-expression is NOT a separator. A naive
    `re.split(';')` broke `Select-Object @{N='G';E={[math]::Round(...)}}` — the
    read-only formatting idiom the module is careful to keep working.

    Bare `|` is deliberately not a separator: pipes are legitimate read chains,
    and their write forms (`| iex`, `| %{ $_.Stop() }`) are caught by _DENY.
    """
    out, buf, depth = [], [], 0
    quote = ""
    i, n = 0, len(command)
    while i < n:
        ch = command[i]
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch in "'\"":
            quote = ch
            buf.append(ch)
        elif ch in "([{":
            depth += 1
            buf.append(ch)
        elif ch in ")]}":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif depth == 0 and (ch in ";\n"):
            out.append("".join(buf))
            buf = []
        elif depth == 0 and ch in "&|" and i + 1 < n and command[i + 1] == ch:
            out.append("".join(buf))
            buf = []
            i += 2
            continue
        else:
            buf.append(ch)
        i += 1
    out.append("".join(buf))
    return [s.strip() for s in out if s.strip()]

# Static .NET calls. A blanket `::` ban rejected `[math]::Round($_.Size/1GB,2)` —
# the standard read-only formatting idiom — so a real triage answered "disk:
# unable to query" four times in a row. Allow pure-computation types only;
# everything else ([System.IO.File]::Delete, [Diagnostics.Process]::Start, …)
# still fails closed.
_STATIC_CALL = re.compile(r"\[([A-Za-z_][\w.]*)\]\s*::", re.IGNORECASE)
_PURE_TYPES = frozenset({
    "math", "string", "system.string", "datetime", "system.datetime", "timespan",
    "system.timespan", "int", "int32", "int64", "double", "decimal", "convert",
    "system.convert", "guid", "system.guid", "version", "system.version",
    "regex", "system.text.regularexpressions.regex", "char", "byte", "bool",
    "boolean", "ipaddress", "system.net.ipaddress", "enum", "array",
})

# Console tools that only read when used with these subcommands/flags. `reg query`
# and `wmic ... get` are reads; `reg add` and `wmic ... call` are not.
_CONSOLE_READ = (
    (re.compile(r"\breg(\.exe)?\b", re.IGNORECASE), re.compile(r"\breg(\.exe)?\s+query\b", re.IGNORECASE)),
    (re.compile(r"\bwmic\b", re.IGNORECASE), re.compile(r"\bwmic\b[^|;]*\b(get|list)\b", re.IGNORECASE)),
    (re.compile(r"\bcmd(\.exe)?\b", re.IGNORECASE), re.compile(r"\bcmd(\.exe)?\s+/c\b", re.IGNORECASE)),
)


def _classify_command(command: str) -> str:
    """Return "read" if the server can prove *command* only observes state, else
    "write". Default-deny: unknown verbs or any deny-listed construct → "write".

    Every statement must independently prove read. The old version scanned the
    whole string for Verb-Noun pairs and returned read if those were all read
    verbs, so `Get-Date; ri C:\\x` passed — one innocent cmdlet vouched for a
    Remove-Item alias the regex never looked at. Verified live before the fix.
    """
    if _DENY.search(command):
        return "write"
    # Static .NET calls: pure-computation types only. Checked on the whole string
    # because a [type]::member can span a statement boundary in odd formattings.
    for m in _STATIC_CALL.finditer(command):
        if m.group(1).lower().removeprefix("system.") not in _PURE_TYPES \
                and m.group(1).lower() not in _PURE_TYPES:
            return "write"
    if "::" in _STATIC_CALL.sub("", command):  # `::` not attached to a [Type]
        return "write"

    statements = _split_statements(command)
    if not statements:
        return "write"
    return "read" if all(_statement_is_read(s) for s in statements) else "write"


def _statement_is_read(stmt: str) -> str | bool:
    """True only if this single statement provably observes state."""
    # First bareword of the statement: a destructive alias (ri/spsv/del/...) that
    # carries no Verb-Noun pair the loop below would inspect.
    head_src = re.sub(r"^[(\[&\s]+", "", stmt)
    head = head_src.split(None, 1)[0].lower() if head_src else ""
    if head in _WRITE_ALIASES:
        return False
    # Console tools: allowed only in their read-only form.
    console_read = False
    for present, read_form in _CONSOLE_READ:
        if present.search(stmt):
            if not read_form.search(stmt):
                return False
            console_read = True
    pairs = _VERB_NOUN.findall(stmt)
    if not pairs:
        # `reg query` / `wmic get` prove read without a Verb-Noun cmdlet. A pure
        # pipe segment like `Select Name` (Select is a read verb but the alias
        # form has no noun) is allowed only when the whole command's other
        # statements carried the read — but each statement here stands alone, so
        # a statement with no recognizable read construct fails closed.
        return console_read
    for verb, noun in pairs:
        verb = verb.lower()
        if verb not in _READ_VERBS:
            return False
        if verb == "format" and f"{verb}-{noun.lower()}" not in _FORMAT_READ:
            return False
    return True


# ---------------------------------------------------------------------------
# Registered scripts (fixed bodies; parameters travel protocol-level)
# ---------------------------------------------------------------------------

register_script(
    "endpoint_services",
    """
param([string]$Name='*', [string]$Status='')
$svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
if ($Status) { $svc = $svc | Where-Object { $_.Status.ToString() -eq $Status } }
$svc | Select-Object Name, DisplayName,
    @{n='Status';e={$_.Status.ToString()}},
    @{n='StartType';e={$_.StartType.ToString()}} |
    ConvertTo-Json -Depth 3 -Compress
""",
)

register_script(
    "endpoint_eventlog",
    """
param([string]$LogName='System', [int]$MaxEvents=50, [int]$Level=0, [int]$SinceHours=24)
$filter = @{ LogName = $LogName }
if ($SinceHours -gt 0) { $filter['StartTime'] = (Get-Date).AddHours(-$SinceHours) }
if ($Level -gt 0) { $filter['Level'] = $Level }
$ev = Get-WinEvent -FilterHashtable $filter -MaxEvents $MaxEvents -ErrorAction SilentlyContinue
$ev | Select-Object @{n='TimeCreated';e={$_.TimeCreated.ToString('o')}},
    Id, LevelDisplayName, ProviderName,
    @{n='Message';e={ if ($_.Message) { $_.Message.Substring(0,[Math]::Min(500,$_.Message.Length)) } }} |
    ConvertTo-Json -Depth 4 -Compress
""",
)

# Combined one-session snapshot for fan-out: OS/uptime + auto services that are
# not running + recent System errors. One PSRP session per host, not three.
register_script(
    "endpoint_snapshot",
    """
param([int]$SinceHours=24, [int]$MaxEvents=20)
$os = Get-CimInstance Win32_OperatingSystem
$autoStopped = Get-Service |
    Where-Object { $_.StartType -eq 'Automatic' -and $_.Status -ne 'Running' } |
    Select-Object Name, DisplayName, @{n='Status';e={$_.Status.ToString()}}
$since = (Get-Date).AddHours(-$SinceHours)
$errs = Get-WinEvent -FilterHashtable @{LogName='System';Level=1,2;StartTime=$since} `
        -MaxEvents $MaxEvents -ErrorAction SilentlyContinue |
    Select-Object @{n='TimeCreated';e={$_.TimeCreated.ToString('o')}}, Id, ProviderName,
        @{n='Message';e={ if ($_.Message) { $_.Message.Substring(0,[Math]::Min(300,$_.Message.Length)) } }}
[pscustomobject]@{
    hostname            = $env:COMPUTERNAME
    os                  = $os.Caption
    lastBoot            = $os.LastBootUpTime.ToString('o')
    uptimeHours         = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours, 1)
    freeMemMB           = [math]::Round($os.FreePhysicalMemory / 1024)
    totalMemMB          = [math]::Round($os.TotalVisibleMemorySize / 1024)
    stoppedAutoServices = @($autoStopped)
    recentSystemErrors  = @($errs)
} | ConvertTo-Json -Depth 5 -Compress
""",
)

# Fault-triage bundle: every area is independently try/catch'd inside the
# script so one inaccessible area (e.g. Security log with no audit policy)
# doesn't take down the rest. Evidence collection only — no symptom parsing,
# no rules engine; the calling model does the diagnosis from the returned facts.
register_script(
    "endpoint_triage",
    """
param([int]$SinceHours=24, [string]$Areas='os,storage,services,events')
$since = (Get-Date).AddHours(-$SinceHours)
$areaList = $Areas -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }
$result = @{}

if ($areaList -contains 'os') {
    try {
        $os = Get-CimInstance Win32_OperatingSystem
        $cbsPending = Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending'
        $wuPending = Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired'
        $pfro = Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue
        $result['os'] = @{
            caption        = $os.Caption
            version        = $os.Version
            buildNumber    = $os.BuildNumber
            lastBootUpTime = $os.LastBootUpTime.ToString('o')
            uptimeHours    = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours, 1)
            rebootPending  = [bool]($cbsPending -or $wuPending -or $pfro)
        }
    } catch { $result['os'] = @{ error = $_.Exception.Message } }
}

if ($areaList -contains 'storage') {
    try {
        $disks = Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" -ErrorAction Stop | ForEach-Object {
            $pct = if ($_.Size) { [math]::Round($_.FreeSpace / $_.Size * 100, 1) } else { 0 }
            [pscustomobject]@{ drive = $_.DeviceID; size = $_.Size; free = $_.FreeSpace; pctFree = $pct }
        }
        $result['storage'] = @($disks)
    } catch { $result['storage'] = @{ error = $_.Exception.Message } }
}

if ($areaList -contains 'services') {
    try {
        $stopped = Get-CimInstance Win32_Service -Filter "StartMode='Auto' and State!='Running'" -ErrorAction Stop |
            Select-Object Name, DisplayName, StartMode
        $result['services'] = @($stopped)
    } catch { $result['services'] = @{ error = $_.Exception.Message } }
}

if ($areaList -contains 'events') {
    try {
        $ev = Get-WinEvent -FilterHashtable @{LogName='System','Application'; Level=1,2; StartTime=$since} -ErrorAction SilentlyContinue -ErrorVariable evErr
    if ($evErr -and $evErr[0].Exception.Message -notmatch 'No events were found') {
        throw $evErr[0].Exception.Message
    }
        $grouped = $ev | Group-Object ProviderName, Id, LevelDisplayName |
            Select-Object @{n='provider';e={$_.Group[0].ProviderName}}, @{n='id';e={$_.Group[0].Id}},
                @{n='level';e={$_.Group[0].LevelDisplayName}}, @{n='count';e={$_.Count}},
                @{n='sample';e={ if ($_.Group[0].Message) { $_.Group[0].Message.Substring(0,[Math]::Min(200,$_.Group[0].Message.Length)) } }}
        $unexpected = $ev | Where-Object { $_.Id -in 6008, 41, 1001 } |
            Select-Object @{n='time';e={$_.TimeCreated.ToString('o')}}, Id, ProviderName
        # Level=1,2 is Critical AND Error — naming the bucket "critical" made a
        # model report routine errors as criticals, so the level is carried per row.
        $result['events'] = @{ errors = @($grouped); unexpectedShutdowns = @($unexpected) }
    } catch { $result['events'] = @{ error = $_.Exception.Message } }
}

if ($areaList -contains 'network') {
    try {
        $adapters = Get-NetAdapter -ErrorAction Stop | Select-Object Name, Status, LinkSpeed
        $ips = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop | Select-Object InterfaceAlias, IPAddress
        $dns = Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop | Select-Object InterfaceAlias, ServerAddresses
        $result['network'] = @{ adapters = @($adapters); ipAddresses = @($ips); dnsServers = @($dns) }
    } catch { $result['network'] = @{ error = $_.Exception.Message } }
}

if ($areaList -contains 'logon') {
    try {
        $failed = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=$since} -ErrorAction SilentlyContinue -ErrorVariable evErr |
            ForEach-Object { [pscustomobject]@{ account = $_.Properties[5].Value; status = $_.Properties[7].Value } }
        $failedGrouped = $failed | Group-Object account, status |
            Select-Object @{n='account';e={$_.Group[0].account}}, @{n='status';e={$_.Group[0].status}},
                @{n='count';e={$_.Count}}
    if ($evErr -and $evErr[0].Exception.Message -notmatch 'No events were found') {
        throw $evErr[0].Exception.Message
    }
        $lockouts = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4740; StartTime=$since} -ErrorAction SilentlyContinue -ErrorVariable evErr |
            Select-Object @{n='time';e={$_.TimeCreated.ToString('o')}}, @{n='account';e={$_.Properties[0].Value}}
    if ($evErr -and $evErr[0].Exception.Message -notmatch 'No events were found') {
        throw $evErr[0].Exception.Message
    }
        $result['logon'] = @{ failedLogons = @($failedGrouped); lockouts = @($lockouts) }
    } catch { $result['logon'] = @{ error = $_.Exception.Message } }
}

if ($areaList -contains 'updates') {
    try {
        $hotfixes = Get-HotFix -ErrorAction Stop | Sort-Object InstalledOn -Descending |
            Select-Object -First 10 HotFixID, Description,
                @{n='installedOn';e={ if ($_.InstalledOn) { $_.InstalledOn.ToString('o') } }}
        $result['updates'] = @($hotfixes)
    } catch { $result['updates'] = @{ error = $_.Exception.Message } }
}

if ($areaList -contains 'performance') {
    try {
        $procs = Get-Process -ErrorAction Stop
        $topCpu = $procs | Sort-Object CPU -Descending | Select-Object -First 5 Name, Id, @{n='cpu';e={$_.CPU}}
        $topMem = $procs | Sort-Object WS -Descending | Select-Object -First 5 Name, Id, @{n='workingSetMB';e={[math]::Round($_.WS/1MB,1)}}
        $result['performance'] = @{ topCpu = @($topCpu); topMemory = @($topMem) }
    } catch { $result['performance'] = @{ error = $_.Exception.Message } }
}

if ($areaList -contains 'gpo') {
    try {
        $gpo = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-GroupPolicy/Operational','Application'; Id=1030,1058,1085,7016; StartTime=$since} -ErrorAction SilentlyContinue -ErrorVariable evErr
    if ($evErr -and $evErr[0].Exception.Message -notmatch 'No events were found') {
        throw $evErr[0].Exception.Message
    }
        $result['gpo'] = @($gpo | Group-Object ProviderName, Id |
            Select-Object @{n='provider';e={$_.Group[0].ProviderName}}, @{n='id';e={$_.Group[0].Id}},
                @{n='count';e={$_.Count}})
    } catch { $result['gpo'] = @{ error = $_.Exception.Message } }
}

$result | ConvertTo-Json -Depth 6 -Compress
""",
)


# ---------------------------------------------------------------------------
# Target enumeration
# ---------------------------------------------------------------------------

def _computer_hosts(data) -> list[str]:
    """Pull usable FQDNs (DNSHostName) from Get-ADComputer output."""
    return [c.get("DNSHostName") for c in as_list(data) if c.get("DNSHostName")]


# ---------------------------------------------------------------------------
# endpoint_triage area handling
# ---------------------------------------------------------------------------

_TRIAGE_AREAS = frozenset({
    "os", "storage", "services", "events", "network", "logon",
    "updates", "performance", "gpo",
})
_DEFAULT_TRIAGE_AREAS = ("os", "storage", "services", "events")

# ponytail: two hardcoded thresholds (10% free, 10 criticals/window) — good
# enough as "cheap fact" gates; make configurable if a real deployment needs
# different noise floors per host class.
_LOW_FREE_PCT = 10
_HIGH_CRITICAL_COUNT = 10


def _check_triage_areas(areas: str) -> tuple[list[str], str | None]:
    """Same error-return shape as _check_name_filter: (keys, error-or-None)."""
    keys = [a.strip() for a in areas.split(",") if a.strip()] if areas else list(_DEFAULT_TRIAGE_AREAS)
    bad = [k for k in keys if k not in _TRIAGE_AREAS]
    if bad:
        return [], (f"Unknown triage area(s): {', '.join(bad)}. Valid areas: "
                     f"{', '.join(sorted(_TRIAGE_AREAS))}")
    return keys, None


def _triage_flags(data: dict, since_hours: int) -> list[str]:
    """Cheap numeric/boolean threshold flags only — facts, not diagnoses."""
    flags: list[str] = []
    # An area that FAILED must never read as an area that found nothing. Every
    # check below treats a missing/short list as "healthy", so a triage of a host
    # whose Security log or CIM the account cannot read used to come back with no
    # flags at all — a clean bill of health for a machine nobody could see.
    # Surfaced first so it heads the summary a model reads.
    for area, value in data.items():
        if isinstance(value, dict) and value.get("error"):
            flags.append(f"{area}: UNAVAILABLE — {value['error']}")
    os_area = data.get("os")
    if isinstance(os_area, dict) and os_area.get("rebootPending"):
        flags.append("os: reboot pending")
    storage = data.get("storage")
    if isinstance(storage, list):
        for disk in storage:
            pct = disk.get("pctFree")
            if isinstance(pct, (int, float)) and pct < _LOW_FREE_PCT:
                flags.append(f"storage: {disk.get('drive')} {pct}% free")
    services = data.get("services")
    if isinstance(services, list) and services:
        flags.append(f"services: {len(services)} auto services stopped")
    events = data.get("events")
    if isinstance(events, dict):
        errors = events.get("errors") or []
        total = sum(e.get("count", 0) for e in errors)
        if total > _HIGH_CRITICAL_COUNT:
            # Level 1,2 = Critical + Error; don't call the sum "critical".
            flags.append(f"events: {total} error/critical in {since_hours}h")
        shutdowns = events.get("unexpectedShutdowns") or []
        if shutdowns:
            flags.append(f"events: {len(shutdowns)} unexpected shutdown/bugcheck event(s)")
    return flags


def register_endpoint_domain_tools(mcp):
    """Register read-only endpoint diagnostic tools."""

    @mcp.tool()
    def endpoint_services(
        computer: str = "", name: str = "*", status: str = "", limit: int = 0, offset: int = 0
    ) -> dict:
        """
        List Windows services on a domain computer (connects to it directly).

        Args:
            computer: Target computer FQDN; defaults to AD_DEFAULT_SERVER (the DC
                the server is already configured for), same as the GPO/AD tools.
                WinRM must be enabled on the target.
            name: Service name filter, wildcards allowed (default all).
            status: Optional exact status filter, e.g. "Running" or "Stopped".
            limit: Max rows (0 = server default). offset: pagination offset.

        Returns:
            Envelope with a paged list of {Name, DisplayName, Status, StartType}.
        """
        computer = _server(computer)
        try:
            data = as_list(run_script(computer, "endpoint_services",
                                      {"Name": name or "*", "Status": status}))
        except RemotingError as exc:
            return envelope(data=[], target_server=computer, errors=[exc.to_dict()])
        _all = data
        page, truncated = paginate(_all, limit or None, offset)
        total = len(_all)
        return envelope(data=page, target_server=computer, truncated=truncated, total=total)

    @mcp.tool()
    def endpoint_eventlog(
        computer: str = "",
        log: Literal["System", "Application", "Security", "Setup"] = "System",
        level: Literal[0, 1, 2, 3, 4] = 0,
        since_hours: int = 24, max_events: int = 50,
    ) -> dict:
        """
        Read Windows Event Log entries off a domain computer (direct connect,
        via the same PSRP path the GPO/AD tools use).

        Args:
            computer: Target computer FQDN; defaults to AD_DEFAULT_SERVER (the DC
                the server already talks to). WinRM must be enabled on the target.
            log: Event log name — "System", "Application", "Security", etc.
            level: Filter by level (1=Critical, 2=Error, 3=Warning, 4=Info);
                0 = all levels.
            since_hours: Only events newer than this many hours (0 = no time bound).
            max_events: Cap on returned events (newest first).

        Returns:
            Envelope with a list of {TimeCreated, Id, LevelDisplayName,
            ProviderName, Message}.
        """
        computer = _server(computer)
        try:
            data = as_list(run_script(computer, "endpoint_eventlog", {
                "LogName": log, "MaxEvents": max_events,
                "Level": level, "SinceHours": since_hours,
            }))
        except RemotingError as exc:
            return envelope(data=[], target_server=computer, errors=[exc.to_dict()])
        return envelope(data=data, target_server=computer)

    @mcp.tool()
    def endpoint_run(computer: str = "", command: str = "") -> dict:
        """
        LAST RESORT: run a READ-ONLY PowerShell command on a domain computer.

        Prefer the purpose-built tools — they answer the common questions in ONE
        remote round-trip instead of many, and their output is structured:
          * endpoint_triage  - os/storage/services/events/network/logon/updates/
                               performance/gpo in a single call. Use this for
                               "why is X slow", "is X healthy", disk space, CPU
                               and memory hogs, patch level, stopped services.
          * endpoint_services / endpoint_eventlog / endpoint_snapshot - focused reads.
        Reach for endpoint_run only when none of those cover what you need.

        The SERVER decides whether the command is a read or a write — the caller
        does not. Only commands the server can prove observe state (Get-*, Test-*,
        Measure-*, …, no redirection/eval/process control) are run here; anything
        else is refused with guidance to use endpoint_exec, which is write-gated
        and confirm-required. This lets you run arbitrary diagnostics on any box
        without ever enabling the write namespace.

        Args:
            computer: Target computer FQDN; defaults to AD_DEFAULT_SERVER (the DC).
                WinRM must be enabled on the target.
            command: PowerShell to run; must classify read-only server-side.

        Returns:
            Envelope with the command's text output, or an error if the command
            is classified as a write.
        """
        computer = _server(computer)
        if not command:
            return envelope(data=None, target_server=computer, errors=[{
                "server": computer, "code": ErrorCode.UNSUPPORTED.value,
                "message": "command is required.",
            }])
        if _classify_command(command) != "read":
            return envelope(data=None, target_server=computer, errors=[{
                "server": computer,
                "code": ErrorCode.UNSUPPORTED.value,
                "message": ("Command classified as a write by the server. Use endpoint_exec "
                            "(requires MCP_ENABLE_WRITES_ENDPOINT + confirm==computer)."),
            }])
        out = run_command(computer, command)
        return envelope(data={"output": out}, target_server=computer)

    @mcp.tool()
    def endpoint_snapshot(computer: str = "", since_hours: int = 24) -> dict:
        """
        One-call health snapshot of a domain computer: OS/uptime/memory,
        automatic services that aren't running, and recent System errors.

        Args:
            computer: Target computer FQDN; defaults to AD_DEFAULT_SERVER (the DC).
                WinRM must be enabled on the target.
            since_hours: Window for the recent-error scan.

        Returns:
            Envelope whose data is the snapshot object.
        """
        computer = _server(computer)
        try:
            data = run_script(computer, "endpoint_snapshot", {"SinceHours": since_hours})
        except RemotingError as exc:
            return envelope(data=None, target_server=computer, errors=[exc.to_dict()])
        return envelope(data=data, target_server=computer)

    @mcp.tool()
    def endpoint_triage(computer: str = "", since_hours: int = 24, areas: str = "") -> dict:
        """
        Gather fault-triage evidence from ONE host so the CALLING MODEL can
        diagnose a described symptom. This tool only collects evidence — no
        symptom-string parsing, no rules engine, no inference lives here or in
        the remote script; only cheap numeric/boolean threshold `flags` are
        computed (facts crossing a threshold, never a conclusion). Use the
        symptom to choose `areas`, e.g.:
          - "can't log in" -> areas="logon,events,os,network"
          - "it's slow" -> areas="performance,storage,events"
          - "a service keeps dying" -> areas="services,events,storage"

        Args:
            computer: Target computer FQDN; defaults to AD_DEFAULT_SERVER.
                WinRM must be enabled on the target.
            since_hours: Lookback window for events/logon/os checks.
            areas: Comma-separated subset of {os, storage, services, events,
                network, logon, updates, performance, gpo}; empty = the
                default core set (os, storage, services, events). An unknown
                key is an error, not a silent skip.

        Returns:
            Envelope whose data maps area name -> that area's findings (or
            {"error": ...} if only that area failed on the host), plus a
            top-level `flags` list of threshold-crossing facts.
        """
        computer = _server(computer)
        keys, err = _check_triage_areas(areas)
        if err:
            return envelope(data=None, target_server=computer, errors=[{
                "server": computer, "code": ErrorCode.UNSUPPORTED.value, "message": err,
            }])
        try:
            data = run_script(computer, "endpoint_triage",
                              {"SinceHours": since_hours, "Areas": ",".join(keys)}) or {}
        except RemotingError as exc:
            # Unreachable/unresolvable host is a normal triage outcome ("the box
            # is down" is an answer), so report it in the envelope like every
            # other namespace does instead of raising a hard tool error.
            return envelope(data=None, target_server=computer, errors=[exc.to_dict()])
        result = envelope(data=data, target_server=computer)
        result["flags"] = _triage_flags(data, since_hours)
        return result

    @mcp.tool()
    def endpoint_collect(
        name_filter: str = "", since_hours: int = 24, max_hosts: int = 25, offset: int = 0,
    ) -> dict:
        """
        Fan out a health snapshot across every (enabled) computer in the domain.

        Enumerates AD computer objects from the default DC, then connects to each
        in parallel and collects endpoint_snapshot. Unreachable hosts (WinRM off,
        offline) land in `errors`, not a hard failure.

        Args:
            name_filter: Optional AD "Name -like" wildcard to scope the sweep.
            since_hours: Window for each host's recent-error scan.
            max_hosts: Cap on hosts contacted per call (pagination via offset).
                ponytail: hard cap so a big domain can't blow up one call; page
                through with offset for full coverage.
            offset: Host-list offset for pagination.

        Returns:
            Envelope whose data maps hostname -> snapshot; failed hosts in errors.
        """
        dc = config.settings.default_server
        err = _check_name_filter(name_filter)
        if err:
            return envelope(data={}, target_server=dc,
                            errors=[{"server": dc, "code": ErrorCode.UNSUPPORTED.value, "message": err}])
        # Enabled stays ANDed in: a name filter scopes the sweep, it doesn't
        # widen it to decommissioned computer objects.
        flt = (f"Enabled -eq 'true' -and Name -like '{name_filter}'"
               if name_filter else "Enabled -eq 'true'")
        computers = run_cmdlet(dc, "Get-ADComputer",
                               {"Filter": flt, "Properties": ["DNSHostName"]})
        hosts = _computer_hosts(computers)
        _all = hosts
        page, truncated = paginate(_all, max_hosts, offset)
        total = len(_all)
        results, errors = fan_out(
            page, lambda h: run_script(h, "endpoint_snapshot", {"SinceHours": since_hours})
        )
        return envelope(data=results, target_server=page, truncated=truncated,
                        errors=errors, total=total)


def register_endpoint_domain_write_tools(mcp):
    """RDP-equivalent remote control. GATED: only registered when
    MCP_ENABLE_WRITES + MCP_ENABLE_WRITES_ENDPOINT are set; otherwise these
    tools are invisible to clients and the read-only posture is unchanged."""

    @write_tool(mcp, "endpoint", destructive_target="computer")
    def endpoint_exec(computer: str, command: str, dry_run: bool = True, confirm: str = "") -> dict:
        """
        Run an arbitrary PowerShell command on a domain computer — the
        RDP-equivalent "do anything remotely" tool.

        DANGER: this executes caller-supplied code on the target as the PSRP
        account. It is gated (see module docstring) and destructive-confirmed:
        a real run requires dry_run=False AND confirm set to the exact computer
        name. Every call is audited (command text included).

        Args:
            computer: Target computer FQDN (WinRM must be enabled on it).
            command: PowerShell to run remotely.
            dry_run: When True (default) returns the planned command, runs nothing.
            confirm: Must equal `computer` to permit a non-dry-run execution.

        Returns:
            Envelope with the command's text output (or the dry-run plan).
        """
        if dry_run:
            return envelope(
                data={"dry_run": True, "computer": computer, "command": command},
                target_server=computer,
            )
        out = run_command(computer, command)
        return envelope(data={"dry_run": False, "output": out}, target_server=computer)

    @write_tool(mcp, "endpoint", destructive_target="computer")
    def endpoint_restart_service(
        computer: str, service: str, dry_run: bool = True, confirm: str = ""
    ) -> dict:
        """
        Restart a Windows service on a domain computer (structured, audited).

        Uses Restart-Service with the name as a bound parameter (not interpolated).
        Gated + destructive-confirmed like endpoint_exec.

        Args:
            computer: Target computer FQDN. service: service name.
            dry_run: True returns the plan; False (with confirm==computer) restarts.
            confirm: Must equal `computer` for a real restart.
        """
        return plan_or_run(computer, "Restart-Service", {"Name": service, "Force": True}, dry_run)
