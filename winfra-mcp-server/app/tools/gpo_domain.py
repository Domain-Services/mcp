"""Live-domain GPO tools: read the AD/SYSVOL Group Policy state and (gated) write to it.

All execution goes through ``app.remoting`` (PSRP): whitelisted cmdlets with
protocol-level parameters, or fixed registered scripts for composite queries.
User input is never interpolated into PowerShell source text.
"""

from __future__ import annotations

from app import config
from app.remoting import (
    ErrorCode,
    RemotingError,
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
from app.remoting.executor import dc_list_cache_age

# ---------------------------------------------------------------------------
# Cmdlet whitelist
# ---------------------------------------------------------------------------

allow_cmdlets(
    {
        "Get-GPO",
        "Get-GPOReport",
        "Get-GPPermission",
        "Get-GPInheritance",
        "Get-ADOrganizationalUnit",
        "Get-ADDomain",
        "Get-ADObject",
        "Get-ADRootDSE",
        "Get-GPStarterGPO",
        # writes
        "New-GPO",
        "Rename-GPO",
        "Set-GPRegistryValue",
        "New-GPLink",
        "Remove-GPLink",
        "Set-GPLink",
        "Set-GPPermission",
        "Backup-GPO",
        "Restore-GPO",
        "Import-GPO",
        "Remove-GPO",
    }
)


def _server(server: str) -> str:
    return server or config.settings.default_server


# ---------------------------------------------------------------------------
# Registered scripts (composite reads/writes not expressible as one cmdlet)
# ---------------------------------------------------------------------------

# gpo_get: Get-GPOReport emits XML; parse it to a JSON-able structure server-side
# instead of shipping raw XML/HTML back to the caller.
register_script(
    "gpo_report_json",
    """
param([string]$Guid, [string]$Name)
$target = if ($Guid) { @{Guid = $Guid} } else { @{Name = $Name} }
$xmlText = Get-GPOReport @target -ReportType Xml -ErrorAction Stop
[xml]$xml = $xmlText
$gpo = $xml.GPO
# Verified live: for a GPO that does not exist, Get-GPOReport fails
# non-terminating, $xmlText is null, [xml]$null yields an empty document and
# every field below reads as $null -- so the tool returned a complete-looking
# GPO object with all-null values instead of an error. Fail loudly instead.
if (-not $gpo -or -not $gpo.Name) {
    throw "GPO not found: $(if ($Guid) { $Guid } else { $Name })"
}
$extensions = @()
foreach ($section in @($gpo.Computer.ExtensionData, $gpo.User.ExtensionData)) {
    if (-not $section) { continue }
    $scope = if ($section -eq $gpo.Computer.ExtensionData) { "Computer" } else { "User" }
    foreach ($ext in @($section.Extension)) {
        if (-not $ext) { continue }
        $extensions += [pscustomobject]@{
            scope = $scope
            name  = $ext.type
            settings = ($ext.ChildNodes | ForEach-Object {
                [pscustomobject]@{ name = $_.Name; value = $_.InnerText }
            })
        }
    }
}
[pscustomobject]@{
    name           = $gpo.Name
    guid           = $gpo.Identifier.Identifier.'#text'
    createdTime    = $gpo.CreatedTime
    modifiedTime   = $gpo.ModifiedTime
    computerEnabled = $gpo.Computer.Enabled
    userEnabled    = $gpo.User.Enabled
    # Where-Object is load-bearing: an UNLINKED GPO has no LinksTo element, and
    # piping that $null through ForEach-Object still emits one object whose
    # fields are all $null. Verified live -- gpo_get reported the unlinked "Dev
    # Baseline" as having one link, contradicting gpo_unlinked.
    linksTo        = @($gpo.LinksTo | Where-Object { $_.SOMPath } | ForEach-Object {
        [pscustomobject]@{ som = $_.SOMPath; enabled = $_.Enabled; noOverride = $_.NoOverride }
    })
    extensions     = $extensions
} | ConvertTo-Json -Depth 8 -Compress
""",
)

# gpo_links (by GPO): domain-wide gPLink reverse lookup for a GPO guid.
register_script(
    "gpo_links_by_gpo",
    """
param([string]$GpoGuid)
$domain = Get-ADDomain
$targets = @(Get-ADObject -LDAPFilter "(gPLink=*)" -Properties gPLink, distinguishedName, name)
$sitesDn = "CN=Sites," + (Get-ADRootDSE).configurationNamingContext
$targets += @(Get-ADObject -LDAPFilter "(gPLink=*)" -SearchBase $sitesDn -Properties gPLink, distinguishedName, name)
$targets += Get-ADObject -Identity $domain.DistinguishedName -Properties gPLink, distinguishedName, name
$matches = @()
foreach ($t in $targets) {
    if (-not $t.gPLink) { continue }
    $segments = [regex]::Matches($t.gPLink, '\\[LDAP://([^;]+);(\\d+)\\]')
    $order = $segments.Count
    foreach ($seg in $segments) {
        $linkDn = $seg.Groups[1].Value
        $flags = [int]$seg.Groups[2].Value
        if ($linkDn -match [regex]::Escape($GpoGuid)) {
            $matches += [pscustomobject]@{
                target = $t.distinguishedName
                order = $order
                linkEnabled = -not ($flags -band 1)
                enforced = [bool]($flags -band 2)
            }
        }
        $order--
    }
}
$matches | ConvertTo-Json -Depth 4 -Compress
""",
)

# gpo_links (by target OU/site/domain DN): Get-GPInheritance gives order,
# enforced, link-enabled and block-inheritance in one call.
register_script(
    "gpo_links_by_target",
    """
param([string]$Target)
$result = Get-GPInheritance -Target $Target -ErrorAction Stop
if (-not $result) { throw "Target not found: $Target" }
[pscustomobject]@{
    target = $result.Path
    inheritanceBlocked = $result.GpoInheritanceBlocked
    links = @($result.GpoLinks | Where-Object { $_.GpoId } | ForEach-Object {
        [pscustomobject]@{
            name = $_.DisplayName
            guid = $_.GpoId
            order = $_.Order
            enabled = $_.Enabled
            enforced = $_.Enforced
        }
    })
} | ConvertTo-Json -Depth 6 -Compress
""",
)

# gpo_unlinked: GPOs with no gPLink reference anywhere, plus SYSVOL policy
# folders with no matching AD GPO object.
register_script(
    "gpo_unlinked_scan",
    """
$allGpos = @(Get-GPO -All)
$domain = Get-ADDomain
$linkedTargets = @(Get-ADObject -LDAPFilter "(gPLink=*)" -Properties gPLink)
$sitesDn = "CN=Sites," + (Get-ADRootDSE).configurationNamingContext
$linkedTargets += @(Get-ADObject -LDAPFilter "(gPLink=*)" -SearchBase $sitesDn -Properties gPLink)
$linkedTargets += Get-ADObject -Identity $domain.DistinguishedName -Properties gPLink
$linkedGuids = New-Object System.Collections.Generic.HashSet[string]
foreach ($t in $linkedTargets) {
    if (-not $t.gPLink) { continue }
    foreach ($seg in [regex]::Matches($t.gPLink, '\\{([0-9A-Fa-f-]+)\\}')) {
        [void]$linkedGuids.Add($seg.Groups[1].Value.ToLower())
    }
}
$unlinked = @($allGpos | Where-Object { -not $linkedGuids.Contains($_.Id.ToString().ToLower()) } |
    ForEach-Object { [pscustomobject]@{ name = $_.DisplayName; guid = $_.Id.ToString() } })
$sysvolRoot = "\\\\$($domain.DNSRoot)\\SYSVOL\\$($domain.DNSRoot)\\Policies"
$adGuids = New-Object System.Collections.Generic.HashSet[string]
foreach ($g in $allGpos) { [void]$adGuids.Add("{" + $g.Id.ToString().ToUpper() + "}") }
$orphanFolders = @()
if (Test-Path $sysvolRoot) {
    $orphanFolders = @(Get-ChildItem -Path $sysvolRoot -Directory -ErrorAction SilentlyContinue |
        Where-Object { -not $adGuids.Contains($_.Name.ToUpper()) } | ForEach-Object { $_.Name })
}
[pscustomobject]@{ unlinkedGpos = $unlinked; orphanSysvolFolders = $orphanFolders } | ConvertTo-Json -Depth 4 -Compress
""",
)

# gpo_search: search every GPO's report XML for a string (registry key/value/
# setting name) domain-wide, server-side, returning only matches.
register_script(
    "gpo_search_all_settings",
    """
param([string]$SearchText)
$matches = @()
foreach ($g in @(Get-GPO -All)) {
    try {
        $xmlText = Get-GPOReport -Guid $g.Id -ReportType Xml -ErrorAction Stop
    } catch {
        # A GPO whose report fails to generate (scan/permission failure) is NOT
        # "setting not present" -- the old version silently skipped it here,
        # so a caller searching for a setting got a false negative on a GPO
        # nobody could actually read. Surface it as a row the tool can filter
        # into errors[], the same shape gpo_analyze_scan already uses.
        $matches += [pscustomobject]@{ gpoName = $g.DisplayName; gpoGuid = $g.Id.ToString(); error = $_.Exception.Message }
        continue
    }
    if ($xmlText -notmatch [regex]::Escape($SearchText)) { continue }
    [xml]$xml = $xmlText
    foreach ($section in @($xml.GPO.Computer.ExtensionData, $xml.GPO.User.ExtensionData)) {
        if (-not $section) { continue }
        foreach ($ext in @($section.Extension)) {
            if (-not $ext) { continue }
            foreach ($node in $ext.ChildNodes) {
                if ($node.OuterXml -match [regex]::Escape($SearchText)) {
                    $matches += [pscustomobject]@{
                        gpoName = $g.DisplayName
                        gpoGuid = $g.Id.ToString()
                        setting = $node.Name
                        snippet = $node.InnerText
                    }
                }
            }
        }
    }
}
$matches | ConvertTo-Json -Depth 6 -Compress
""",
)

# gpo_rsop: Get-GPResultantSetOfPolicy needs an elevated interactive session
# and does not reliably run over PSRP; use gpresult /x against the target
# instead (documented limitation in the tool docstring).
register_script(
    "gpo_rsop_gpresult",
    """
param([string]$ComputerName, [string]$UserName)
$tmp = [System.IO.Path]::GetTempFileName() + ".xml"
$gpArgs = @("/S", $ComputerName, "/X", $tmp, "/F")
if ($UserName) { $gpArgs += @("/USER", $UserName) }
& gpresult.exe @gpArgs 2>$null | Out-Null
$data = $null
if (Test-Path $tmp) {
    [xml]$xml = Get-Content $tmp -Raw
    $data = [pscustomobject]@{
        computer = $xml.Rsop.ComputerResults.Name
        user = $xml.Rsop.UserResults.Name
        # Where-Object guards the same trap fixed in gpo_report_json's linksTo:
        # an absent XML element is $null, and piping $null through
        # ForEach-Object still emits one item, so a computer with zero applied
        # GPOs reported [null] instead of [].
        appliedComputerGpos = @($xml.Rsop.ComputerResults.Gpo | Where-Object { $_ } | ForEach-Object { $_.Name })
        appliedUserGpos = @($xml.Rsop.UserResults.Gpo | Where-Object { $_ } | ForEach-Object { $_.Name })
    }
    Remove-Item $tmp -ErrorAction SilentlyContinue
}
$data | ConvertTo-Json -Depth 6 -Compress
""",
)

# gpo_wmifilter_list: WMI filter objects live under CN=SOM,CN=WMIPolicy,CN=System
# in the domain NC; cross-reference against every GPO's WmiFilter to flag unused ones.
register_script(
    "gpo_wmifilter_scan",
    """
$domain = Get-ADDomain
$base = "CN=SOM,CN=WMIPolicy,CN=System," + $domain.DistinguishedName
$filters = @(Get-ADObject -LDAPFilter "(objectClass=msWMI-Som)" -SearchBase $base -Properties msWMI-Name, msWMI-ID, msWMI-Parm2, msWMI-Author)
$usedGuids = New-Object System.Collections.Generic.HashSet[string]
foreach ($g in @(Get-GPO -All)) {
    if ($g.WmiFilter) { [void]$usedGuids.Add($g.WmiFilter.Id.ToString().ToLower()) }
}
$result = @($filters | ForEach-Object {
    $guid = $_.'msWMI-ID'
    [pscustomobject]@{
        name   = $_.'msWMI-Name'
        guid   = $guid
        query  = $_.'msWMI-Parm2'
        author = $_.'msWMI-Author'
        unused = -not $usedGuids.Contains(([string]$guid).ToLower())
    }
})
$result | ConvertTo-Json -Depth 4 -Compress
""",
)

# gpo_set_status: no direct Set-GPO cmdlet exists in the GroupPolicy module;
# GpoStatus is a property setter on the object returned by Get-GPO that
# commits directly to AD. Fixed script, no interpolation of user text.
register_script(
    "gpo_set_status",
    """
param([string]$Guid, [string]$Status)
$gpo = Get-GPO -Guid $Guid -ErrorAction Stop
if (-not $gpo) { throw "GPO not found: $Guid" }
$gpo.GpoStatus = $Status
[pscustomobject]@{ guid = $Guid; gpoStatus = $gpo.GpoStatus } | ConvertTo-Json -Compress
""",
)


# gpo_analyze_scan: one pass over every GPO gathering the raw facts the
# Python-side analyzer (_gpo_findings) needs. PowerShell gathers, Python
# analyzes — keeps the analysis unit-testable with no DC.
register_script(
    "gpo_analyze_scan",
    """
$rows = @()
foreach ($g in @(Get-GPO -All)) {
    try {
        # -ErrorAction Stop so a failed report lands in the catch below (which
        # records a per-GPO scan error) instead of [xml]$null silently producing
        # a blank row -- the same trap fixed in gpo_report_json.
        $xmlText = Get-GPOReport -Guid $g.Id -ReportType Xml -ErrorAction Stop
        [xml]$xml = $xmlText
        $gpo = $xml.GPO
        $computerExt = @($gpo.Computer.ExtensionData.Extension) | Where-Object { $_ }
        $userExt = @($gpo.User.ExtensionData.Extension) | Where-Object { $_ }
        $computerCount = ($computerExt | ForEach-Object { $_.ChildNodes.Count } | Measure-Object -Sum).Sum
        $userCount = ($userExt | ForEach-Object { $_.ChildNodes.Count } | Measure-Object -Sum).Sum
        # Report XML is namespace-prefixed (q1:RegistrySettings, q1:Policy), so
        # match on local-name() — a literal element-name lookup silently found
        # nothing and left conflict detection permanently dead.
        $registrySettings = @()
        foreach ($half in @(@{scope="Computer"; node=$gpo.Computer}, @{scope="User"; node=$gpo.User})) {
            if (-not $half.node) { continue }
            # Raw registry values (Preferences / raw RegistrySetting nodes)
            foreach ($node in @($half.node.SelectNodes(".//*[local-name()='RegistrySetting']"))) {
                if (-not $node) { continue }
                $key = $node.SelectSingleNode("*[local-name()='KeyPath']")
                $vn  = $node.SelectSingleNode(".//*[local-name()='Name']")
                $vv  = $node.SelectSingleNode(".//*[local-name()='Number' or local-name()='String']")
                if (-not $key) { continue }
                $registrySettings += [pscustomobject]@{
                    scope = $half.scope
                    key = $key.InnerText
                    valueName = if ($vn) { $vn.InnerText } else { "" }
                    value = if ($vv) { $vv.InnerText } else { "" }
                }
            }
            # ADMX-backed policies: the shape most real GPOs actually use. Name +
            # State is the comparable unit ("Enabled" vs "Disabled" is a conflict).
            foreach ($node in @($half.node.SelectNodes(".//*[local-name()='Policy']"))) {
                if (-not $node) { continue }
                $pn = $node.SelectSingleNode("*[local-name()='Name']")
                $ps = $node.SelectSingleNode("*[local-name()='State']")
                if (-not $pn) { continue }
                $registrySettings += [pscustomobject]@{
                    scope = $half.scope
                    key = "Policy"
                    valueName = $pn.InnerText
                    value = if ($ps) { $ps.InnerText } else { "" }
                }
            }
        }
        # Permissions come from the report XML we already fetched, instead of a
        # SECOND cmdlet per GPO (Get-GPPermission). Measured: gpo_analyze was
        # 4,461 ms warm on a 4-GPO domain doing 2 cmdlets per GPO; this halves the
        # per-GPO work. The XML spells the apply right "Apply Group Policy" —
        # normalise it to the GpoApply token the Python analyzer already expects.
        $permissions = @()
        foreach ($tp in @($xml.GPO.SecurityDescriptor.Permissions.TrusteePermissions)) {
            if (-not $tp) { continue }
            $std = [string]$tp.Standard.GPOGroupedAccessEnum
            $perm = if ($std -match 'Apply Group Policy') { 'GpoApply' } else { $std }
            $permissions += [pscustomobject]@{
                trustee = [string]$tp.Trustee.Name.'#text'
                permission = $perm
            }
        }
        # An absent <LinksTo> still yields one all-null element, which counted as
        # a disabled link and produced a false "all-links-disabled" on a GPO that
        # is simply unlinked. Keep only entries that name a real SOM.
        $links = @($gpo.LinksTo | Where-Object { $_ -and $_.SOMPath })
        $rows += [pscustomobject]@{
            guid = $g.Id.ToString()
            name = $g.DisplayName
            createdTime = $gpo.CreatedTime
            modifiedTime = $gpo.ModifiedTime
            computerEnabled = [bool]$gpo.Computer.Enabled
            userEnabled = [bool]$gpo.User.Enabled
            computerSettingsCount = [int]($computerCount)
            userSettingsCount = [int]($userCount)
            registrySettings = $registrySettings
            wmiFilterId = if ($g.WmiFilter) { $g.WmiFilter.Id } else { $null }
            wmiFilterName = if ($g.WmiFilter) { $g.WmiFilter.Name } else { $null }
            permissions = $permissions
            linkCount = $links.Count
            linksEnabled = @($links | ForEach-Object { $_.Enabled -eq $true -or $_.Enabled -eq "true" })
        }
    } catch {
        $rows += [pscustomobject]@{ guid = $g.Id.ToString(); name = $g.DisplayName; error = $_.Exception.Message }
    }
}
$rows | ConvertTo-Json -Depth 6 -Compress
""",
)


# ---------------------------------------------------------------------------
# Internal helpers (shared by multiple tools, e.g. gpo_inventory)
# ---------------------------------------------------------------------------


def _list_gpos(server: str) -> list[dict]:
    data = run_cmdlet(server, "Get-GPO", {"All": True})
    gpos = []
    for g in as_list(data):
        computer = g.get("Computer") or {}
        user = g.get("User") or {}
        gpos.append(
            {
                "name": g.get("DisplayName"),
                "guid": g.get("Id"),
                "owner": g.get("Owner"),
                "created": g.get("CreationTime"),
                "modified": g.get("ModificationTime"),
                "gpoStatus": g.get("GpoStatus"),
                "wmiFilter": g.get("WmiFilter"),
                "userEnabled": user.get("Enabled"),
                "userAdVersion": user.get("DSVersion"),
                "userSysvolVersion": user.get("SysvolVersion"),
                "computerEnabled": computer.get("Enabled"),
                "computerAdVersion": computer.get("DSVersion"),
                "computerSysvolVersion": computer.get("SysvolVersion"),
            }
        )
    return gpos


def _version_drift(dcs: list[str]) -> tuple[dict[str, dict], list]:
    """Per-GPO AD/SYSVOL versions across every DC, with a `drifted` flag.

    Shared by gpo_version_drift and gpo_inventory, which had near-verbatim
    copies of this loop — the kind of duplication where one copy gets a bug
    fix and the other silently doesn't.
    """
    results, errors = fan_out(dcs, _list_gpos)

    by_guid: dict[str, dict] = {}
    for dc, gpos in results.items():
        for g in gpos:
            entry = by_guid.setdefault(g["guid"], {"name": g["name"], "perDc": {}})
            entry["perDc"][dc] = {
                "userAdVersion": g["userAdVersion"],
                "userSysvolVersion": g["userSysvolVersion"],
                "computerAdVersion": g["computerAdVersion"],
                "computerSysvolVersion": g["computerSysvolVersion"],
            }

    for entry in by_guid.values():
        versions = {tuple(sorted(v.items())) for v in entry["perDc"].values()}
        missing_on = [dc for dc in results if dc not in entry["perDc"]]
        entry["missingOn"] = missing_on
        entry["drifted"] = len(versions) > 1 or bool(missing_on)

    return by_guid, errors


def _diff_flatten(obj, prefix: str = "") -> dict:
    """Flatten a nested dict/list into {dotted.path: scalar} for structural diffing."""
    flat: dict = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            flat.update(_diff_flatten(v, f"{prefix}.{k}" if prefix else str(k)))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            flat.update(_diff_flatten(v, f"{prefix}[{i}]"))
    else:
        flat[prefix] = obj
    return flat


def _diff_reports(a: dict, b: dict) -> dict:
    flat_a, flat_b = _diff_flatten(a), _diff_flatten(b)
    only_a = sorted(set(flat_a) - set(flat_b))
    only_b = sorted(set(flat_b) - set(flat_a))
    changed = sorted(
        k for k in set(flat_a) & set(flat_b) if flat_a[k] != flat_b[k]
    )
    return {
        "only_in_a": [{"path": k, "value": flat_a[k]} for k in only_a],
        "only_in_b": [{"path": k, "value": flat_b[k]} for k in only_b],
        "changed": [{"path": k, "a": flat_a[k], "b": flat_b[k]} for k in changed],
        "identical": not (only_a or only_b or changed),
    }


_SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


def _gpo_findings(rows: list[dict]) -> list[dict]:
    """Pure analysis over gpo_analyze_scan rows. No I/O, fully unit-testable.

    Rows carrying an "error" key are skipped (surfaced separately by the tool).
    """
    findings: list[dict] = []
    good_rows = [r for r in rows if "error" not in r]

    # 1. conflicting-setting: same (scope, key, valueName) set to different
    # values by 2+ GPOs.
    by_setting: dict[tuple, list[tuple[str, str, str]]] = {}
    for r in good_rows:
        for rs in r.get("registrySettings") or []:
            k = (rs.get("scope"), rs.get("key"), rs.get("valueName"))
            by_setting.setdefault(k, []).append((r.get("name"), r.get("guid"), rs.get("value")))
    for (scope, key, value_name), entries in by_setting.items():
        distinct_values = {v for _, _, v in entries}
        if len(distinct_values) < 2:
            continue
        # Two entries from the SAME GPO are not a precedence conflict - the
        # report XML can list one setting twice (the scan walks a descendant
        # axis), and "GPO A conflicts with GPO A" is a high-severity false
        # alarm. A conflict needs at least two distinct GPOs.
        if len({g for _, g, _ in entries}) < 2:
            continue
        names = sorted({n for n, _, _ in entries})
        first_name, first_guid, _ = entries[0]
        detail = ", ".join(f"{n}={v}" for n, v in sorted({(n, v) for n, _, v in entries}))
        findings.append({
            "severity": "high",
            "kind": "conflicting-setting",
            "gpo": first_name,
            "guid": first_guid,
            "detail": f"{scope}\\{key}\\{value_name}: {detail}",
            "others": names,
        })

    for r in good_rows:
        name, guid = r.get("name"), r.get("guid")
        computer_count = r.get("computerSettingsCount") or 0
        user_count = r.get("userSettingsCount") or 0

        if computer_count == 0 and user_count == 0:
            findings.append({
                "severity": "medium", "kind": "empty-gpo", "gpo": name, "guid": guid,
                "detail": "No computer or user settings; still processed at logon.",
            })

        if r.get("userEnabled") is False and user_count > 0:
            findings.append({
                "severity": "high", "kind": "half-disabled-with-settings", "gpo": name, "guid": guid,
                "detail": f"User half disabled while {user_count} user setting(s) exist; they never apply.",
            })
        if r.get("computerEnabled") is False and computer_count > 0:
            findings.append({
                "severity": "high", "kind": "half-disabled-with-settings", "gpo": name, "guid": guid,
                "detail": f"Computer half disabled while {computer_count} computer setting(s) exist; they never apply.",
            })

        # Optimization, not correctness: an enabled half with nothing in it is
        # still evaluated by every client at every refresh. Disabling it is a
        # free logon-time win and is Microsoft's own guidance.
        if r.get("userEnabled") is True and user_count == 0:
            findings.append({
                "severity": "low", "kind": "enabled-empty-half", "gpo": name, "guid": guid,
                "detail": "User half is enabled but empty; disable it to skip user-policy processing.",
            })
        if r.get("computerEnabled") is True and computer_count == 0:
            findings.append({
                "severity": "low", "kind": "enabled-empty-half", "gpo": name, "guid": guid,
                "detail": "Computer half is enabled but empty; disable it to skip computer-policy processing.",
            })

        link_count = r.get("linkCount") or 0
        links_enabled = r.get("linksEnabled") or []
        if link_count == 0:
            findings.append({
                "severity": "medium", "kind": "unlinked", "gpo": name, "guid": guid,
                "detail": "GPO has no links anywhere.",
            })
        elif links_enabled and not any(links_enabled):
            findings.append({
                "severity": "medium", "kind": "all-links-disabled", "gpo": name, "guid": guid,
                "detail": f"All {link_count} link(s) are disabled.",
            })

        perms = r.get("permissions")
        # missing/empty perms -> unknown, emit nothing
        if perms and not any("GpoApply" in (p.get("permission") or "") for p in perms):
            findings.append({
                "severity": "high", "kind": "no-apply-permission", "gpo": name, "guid": guid,
                "detail": "No trustee holds GpoApply; the GPO will not apply to anyone (post-MS16-072).",
            })

        if r.get("wmiFilterId") and not r.get("wmiFilterName"):
            findings.append({
                "severity": "medium", "kind": "missing-wmi-filter", "gpo": name, "guid": guid,
                "detail": f"WMI filter {r.get('wmiFilterId')} is referenced but no longer exists.",
            })

    findings.sort(key=lambda f: (_SEVERITY_ORDER.get(f["severity"], 3), f["gpo"] or ""))
    return findings


# ---------------------------------------------------------------------------
# Read tools
# ---------------------------------------------------------------------------


def register_gpo_domain_tools(mcp):
    """Register read-only GPO domain tools."""

    @mcp.tool()
    def gpo_list(server: str = "", limit: int = 0, offset: int = 0) -> dict:
        """
        List every GPO in the domain with identity, ownership, and version state.

        Args:
            server: DC to query (defaults to config.settings.default_server)
            limit: Max results per page (0 = server default)
            offset: Page offset

        Returns:
            Envelope whose data is a page of GPOs: name, guid, owner,
            created/modified timestamps, user/computer enablement, WMI
            filter, and AD-vs-SYSVOL version numbers per scope.
        """
        srv = _server(server)
        gpos = _list_gpos(srv)
        _all = gpos
        page, truncated = paginate(_all, limit or None, offset)
        total = len(_all)
        return envelope(data=page, target_server=srv, truncated=truncated, total=total)

    @mcp.tool()
    def gpo_get(guid: str = "", name: str = "", server: str = "") -> dict:
        """
        Full settings report for one GPO, parsed to JSON (never raw XML).

        Args:
            guid: GPO GUID (preferred; either guid or name is required)
            name: GPO display name (used if guid is empty)
            server: DC to query

        Returns:
            Envelope whose data is a structured report: name, guid,
            created/modified time, user/computer enablement, links, and the
            settings extensions (scope, extension name, setting name/value).
        """
        srv = _server(server)
        try:
            data = run_script(srv, "gpo_report_json", {"Guid": guid, "Name": name})
        except RemotingError as exc:
            # A missing GPO is a normal answer to a question, not a transport
            # fault: return it inside the envelope so the client sees a
            # structured NotFound rather than a hard tool error.
            return envelope(data=None, target_server=srv, errors=[exc.to_dict()])
        return envelope(data=data, target_server=srv)

    @mcp.tool()
    def gpo_links(gpo_guid: str = "", target: str = "", server: str = "") -> dict:
        """
        Links for a GPO, or the link state of an OU/site/domain target.

        Pass exactly one of ``gpo_guid`` (reverse lookup: every place this GPO
        is linked, via a domain-wide gPLink scan) or ``target`` (an OU/site/
        domain distinguishedName: its ordered GPO links, enforced/enabled
        flags, and block-inheritance state via Get-GPInheritance).

        Args:
            gpo_guid: GPO GUID to find links for
            target: OU/site/domain distinguishedName to inspect
            server: DC to query

        Returns:
            Envelope with link order, enforced, link-enabled, and (for
            target lookups) block-inheritance state.
        """
        srv = _server(server)
        if gpo_guid:
            data = run_script(srv, "gpo_links_by_gpo", {"GpoGuid": gpo_guid})
        elif target:
            data = run_script(srv, "gpo_links_by_target", {"Target": target})
        else:
            return envelope(
                data=None,
                target_server=srv,
                errors=[{"server": srv, "code": "Unsupported", "message": "gpo_guid or target is required"}],
            )
        return envelope(data=data, target_server=srv)

    @mcp.tool()
    def gpo_unlinked(server: str = "") -> dict:
        """
        Orphaned/unlinked GPOs and SYSVOL policy folders with no AD GPO object.

        Args:
            server: DC to query

        Returns:
            Envelope with two lists: unlinkedGpos (never linked anywhere) and
            orphanSysvolFolders (SYSVOL\\Policies subfolders with no matching
            AD GPO GUID).
        """
        srv = _server(server)
        data = run_script(srv, "gpo_unlinked_scan")
        return envelope(data=data, target_server=srv)

    @mcp.tool()
    def gpo_permissions(guid: str = "", name: str = "", server: str = "") -> dict:
        """
        Delegation ACLs (trustee, permission level) for one GPO.

        Args:
            guid: GPO GUID (preferred)
            name: GPO display name (used if guid is empty)
            server: DC to query

        Returns:
            Envelope whose data is the list of permission entries from
            Get-GPPermission -All (trustee, trustee type, permission).
        """
        srv = _server(server)
        target = {"Guid": guid} if guid else {"Name": name}
        data = run_cmdlet(srv, "Get-GPPermission", {**target, "All": True})
        return envelope(data=as_list(data), target_server=srv)

    @mcp.tool()
    def gpo_search(query: str, server: str = "", limit: int = 0, offset: int = 0) -> dict:
        """
        Search all GPO settings domain-wide by registry key, value, string, or setting name.

        Matching happens server-side (each GPO's report is scanned in
        PowerShell); only matches are returned.

        Args:
            query: Text to search for across every GPO's settings report
            server: DC to query
            limit: Max results per page (0 = server default)
            offset: Page offset

        Returns:
            Envelope whose data is a page of matches: gpoName, gpoGuid,
            setting, snippet.
        """
        srv = _server(server)
        rows = as_list(run_script(srv, "gpo_search_all_settings", {"SearchText": query}))
        # A row that failed to scan (report generation error) is not a "no
        # match" -- surface it in errors[] instead of silently dropping it as
        # if the setting simply wasn't there.
        scan_errors = [
            {"server": srv, "code": "ScanError", "message": r.get("error"),
             "gpo": r.get("gpoName"), "guid": r.get("gpoGuid")}
            for r in rows if "error" in r
        ]
        data = [r for r in rows if "error" not in r]
        _all = data
        page, truncated = paginate(_all, limit or None, offset)
        total = len(_all)
        return envelope(data=page, target_server=srv, truncated=truncated, total=total, errors=scan_errors)

    @mcp.tool()
    def gpo_diff(
        gpo_a: str,
        gpo_b: str = "",
        server_a: str = "",
        server_b: str = "",
    ) -> dict:
        """
        Structurally diff two GPOs, or the same GPO fetched from two different DCs.

        Pass ``gpo_b`` to diff two different GPOs (both by guid or name), or
        leave it empty and set ``server_a``/``server_b`` to diff the same GPO
        (``gpo_a``) as seen from two DCs (useful for SYSVOL replication skew).

        Args:
            gpo_a: First GPO guid or display name
            gpo_b: Second GPO guid or display name (empty = same as gpo_a)
            server_a: DC to fetch gpo_a's report from
            server_b: DC to fetch the second report from
            (identifiers are matched as guid if they look like a GUID, else name)

        Returns:
            Envelope whose data is {only_in_a, only_in_b, changed, identical}
            over the flattened settings tree of both reports.
        """
        srv_a = _server(server_a)
        srv_b = _server(server_b) if (server_b or gpo_b) else srv_a

        def _fetch(identifier: str, srv: str) -> dict:
            is_guid = len(identifier) == 36 and identifier.count("-") == 4
            kwargs = {"Guid": identifier, "Name": ""} if is_guid else {"Guid": "", "Name": identifier}
            return run_script(srv, "gpo_report_json", kwargs)

        try:
            report_a = _fetch(gpo_a, srv_a)
            report_b = _fetch(gpo_b or gpo_a, srv_b)
        except RemotingError as exc:
            # Same underlying script as gpo_get: a missing GPO on either side
            # is a normal answer to a question, not a transport fault -- return
            # it inside the envelope instead of raising a hard tool error.
            return envelope(data=None, target_server=[srv_a, srv_b], errors=[exc.to_dict()])
        diff = _diff_reports(report_a or {}, report_b or {})
        return envelope(data=diff, target_server=[srv_a, srv_b])

    @mcp.tool()
    def gpo_version_drift() -> dict:
        """
        AD-vs-SYSVOL GPO version mismatches across every domain controller.

        Fans out Get-GPO -All to every DC (list_domain_controllers()) and
        flags, per GPO, any DC whose reported AD/SYSVOL version numbers
        differ from the majority (typically a stalled SYSVOL replication).

        Returns:
            Envelope whose data maps gpo guid -> per-DC versions and a
            `drifted` flag; unreachable DCs land in errors, not a hard failure.
        """
        dcs = list_domain_controllers()
        by_guid, errors = _version_drift(dcs)
        return envelope(data=by_guid, target_server=dcs, errors=errors, dc_list_age_s=dc_list_cache_age())

    @mcp.tool()
    def gpo_rsop(computer: str, user: str = "", server: str = "") -> dict:
        """
        Resultant Set of Policy for a computer (and optionally a user).

        LIMITATION: Get-GPResultantSetOfPolicy requires an elevated
        interactive logon session and is not reliably runnable over PSRP.
        This tool instead runs ``gpresult /s <computer> [/user <user>] /x``
        remotely from ``server`` and parses the resulting RSoP XML; it
        requires WinRM double-hop or CredSSP/Kerberos delegation to be
        configured for `server` to query `computer`, and admin rights on
        `computer`. If that's not set up, expect a RemotingFailure/AccessDenied.

        Args:
            computer: Target computer name to compute RSoP for
            user: Optional target username (domain\\user)
            server: DC/host to run gpresult from

        Returns:
            Envelope with the applied computer/user GPO lists.
        """
        srv = _server(server)
        data = run_script(srv, "gpo_rsop_gpresult", {"ComputerName": computer, "UserName": user})
        return envelope(data=data, target_server=srv)

    @mcp.tool()
    def gpo_inventory(server: str = "") -> dict:
        """
        One-call, domain-wide GPO picture designed for LLM consumption.

        Combines the GPO list, unlinked/orphan scan, and version-drift check
        into a single envelope with a `summary` layer (counts and problem
        highlights) so a caller doesn't need to chain multiple tool calls.

        Args:
            server: DC to query for the list/unlinked scan (version drift
                always fans out to every DC regardless of this parameter)

        Returns:
            Envelope whose data is {gpos, unlinked, versionDrift, summary}.
        """
        srv = _server(server)
        gpos = _list_gpos(srv)
        unlinked = run_script(srv, "gpo_unlinked_scan")

        dcs = list_domain_controllers()
        by_guid, drift_errors = _version_drift(dcs)
        drifted_guids = [{"guid": guid, "name": entry["name"]}
                         for guid, entry in by_guid.items() if entry["drifted"]]

        unlinked_gpos = (unlinked or {}).get("unlinkedGpos", [])
        orphan_folders = (unlinked or {}).get("orphanSysvolFolders", [])
        summary = {
            "totalGpos": len(gpos),
            "unlinkedCount": len(unlinked_gpos),
            "orphanSysvolFolderCount": len(orphan_folders),
            "versionDriftCount": len(drifted_guids),
            "dcsQueried": len(dcs),
            "dcsUnreachable": len(drift_errors),
            "problems": {
                "unlinkedGpos": unlinked_gpos,
                "orphanSysvolFolders": orphan_folders,
                "versionDrift": drifted_guids,
            },
        }
        data = {"gpos": gpos, "unlinked": unlinked, "versionDrift": by_guid, "summary": summary}
        return envelope(data=data, target_server=srv, errors=drift_errors)

    @mcp.tool()
    def gpo_wmifilter_list(server: str = "") -> dict:
        """
        WMI filter objects in the domain (name, guid, WQL query, author), flagged unused if no GPO references them.

        Args:
            server: DC to query

        Returns:
            Envelope whose data is a list of filters: name, guid, query,
            author, unused (True if no GPO's WmiFilter points to it).
        """
        srv = _server(server)
        data = as_list(run_script(srv, "gpo_wmifilter_scan"))
        return envelope(data=data, target_server=srv)

    @mcp.tool()
    def gpo_starter_list(server: str = "") -> dict:
        """
        List every Starter GPO in the domain (name, guid, comment).

        Args:
            server: DC to query

        Returns:
            Envelope whose data is a list of starter GPOs: name, guid, comment.
        """
        srv = _server(server)
        try:
            data = run_cmdlet(srv, "Get-GPStarterGPO", {"All": True})
        except RemotingError as exc:
            # Verified on a live DC: with no Starter GPO ever created, the
            # \\<domain>\SYSVOL\<domain>\StarterGPOs folder doesn't exist and the
            # cmdlet fails with a bare "The system cannot find the path
            # specified. (0x80070003)". That's an empty store, not an error.
            if "cannot find the path" in str(exc).lower() or "0x80070003" in str(exc):
                return envelope(data=[], target_server=srv, errors=[{
                    "server": srv, "code": ErrorCode.NOT_FOUND.value,
                    "message": "No Starter GPO store in this domain (none has ever been created).",
                }])
            raise
        gpos = [{"name": g.get("DisplayName"), "guid": g.get("Id"), "comment": g.get("Description")} for g in as_list(data)]
        return envelope(data=gpos, target_server=srv)

    @mcp.tool()
    def gpo_analyze(server: str = "", limit: int = 0, offset: int = 0) -> dict:
        """
        Domain-wide GPO health analysis: conflicts, dead objects, misconfigurations.

        Use this to answer "are my GPOs healthy", "why isn't this GPO
        applying", "what conflicts with what", or "what can I clean up".
        Gathers one raw-fact row per GPO server-side (gpo_analyze_scan), then
        analyzes them in Python for: conflicting registry settings between
        GPOs, empty GPOs, half-disabled GPOs that still carry settings,
        unlinked GPOs, GPOs whose links are all disabled, GPOs with no
        GpoApply trustee (post-MS16-072), and dangling WMI filter references.

        Args:
            server: DC to query
            limit: Max findings per page (0 = server default)
            offset: Page offset

        Returns:
            Envelope whose data is {findings, summary: {gposScanned, high,
            medium, low}}. Per-GPO scan errors land in the envelope's
            `errors` list, not raised.
        """
        srv = _server(server)
        rows = as_list(run_script(srv, "gpo_analyze_scan"))
        scan_errors = [
            {"server": srv, "code": "ScanError", "message": r.get("error"), "gpo": r.get("name"), "guid": r.get("guid")}
            for r in rows if "error" in r
        ]
        findings = _gpo_findings(rows)
        _all = findings
        page, truncated = paginate(_all, limit or None, offset)
        total = len(_all)
        counts = {"high": 0, "medium": 0, "low": 0}
        for f in findings:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        summary = {"gposScanned": len(rows) - len(scan_errors), **counts}
        data = {"findings": page, "summary": summary}
        return envelope(data=data, target_server=srv, errors=scan_errors,
                        truncated=truncated, total=total)


# ---------------------------------------------------------------------------
# Write tools (gated: @write_tool only, never @mcp.tool() directly)
# ---------------------------------------------------------------------------


def register_gpo_domain_write_tools(mcp):
    """Register gated GPO write tools. Invisible to clients unless the gpo gate is open."""

    @write_tool(mcp, "gpo")
    def gpo_create(name: str, comment: str = "", server: str = "", dry_run: bool = True) -> dict:
        """
        Create a new (unlinked) GPO.

        Args:
            name: Display name for the new GPO
            comment: Optional GPO comment
            server: DC to run against
            dry_run: When True (default), return the planned cmdlet+params without executing

        Returns:
            Envelope with the planned or executed New-GPO invocation.
        """
        srv = _server(server)
        params = {"Name": name}
        if comment:
            params["Comment"] = comment
        return plan_or_run(srv, "New-GPO", params, dry_run)

    @write_tool(mcp, "gpo")
    def gpo_rename(guid: str, new_name: str, server: str = "", dry_run: bool = True) -> dict:
        """
        Rename a GPO.

        Args:
            guid: GUID of the GPO to rename
            new_name: New display name
            server: DC to run against
            dry_run: When True (default), return the planned cmdlet+params without executing

        Returns:
            Envelope with the planned or executed Rename-GPO invocation.
        """
        srv = _server(server)
        return plan_or_run(srv, "Rename-GPO", {"Guid": guid, "TargetName": new_name}, dry_run)

    @write_tool(mcp, "gpo")
    def gpo_set_registry_setting(
        guid: str,
        key: str,
        value_name: str,
        value: str,
        value_type: str = "String",
        scope: str = "Computer",
        server: str = "",
        dry_run: bool = True,
    ) -> dict:
        """
        Set a single registry-based GPO setting via Set-GPRegistryValue.

        Args:
            guid: GPO GUID
            key: Full registry key path (e.g. HKLM\\Software\\Policies\\...)
            value_name: Registry value name
            value: Value to set
            value_type: Registry value kind (String, DWord, Binary, MultiString, ExpandString)
            scope: "Computer" or "User"
            server: DC to run against
            dry_run: When True (default), return the planned cmdlet+params without executing

        Returns:
            Envelope with the planned or executed Set-GPRegistryValue invocation.
        """
        srv = _server(server)
        params = {
            "Guid": guid,
            "Key": key,
            "ValueName": value_name,
            "Value": value,
            "Type": value_type,
        }
        return plan_or_run(srv, "Set-GPRegistryValue", params, dry_run)

    @write_tool(mcp, "gpo")
    def gpo_link(
        guid: str,
        target: str,
        enforced: bool = False,
        server: str = "",
        dry_run: bool = True,
    ) -> dict:
        """
        Link a GPO to an OU/site/domain target via New-GPLink.

        Args:
            guid: GPO GUID
            target: OU/site/domain distinguishedName
            enforced: Whether the link should be enforced
            server: DC to run against
            dry_run: When True (default), return the planned cmdlet+params without executing

        Returns:
            Envelope with the planned or executed New-GPLink invocation.
        """
        srv = _server(server)
        params = {"Guid": guid, "Target": target, "LinkEnabled": "Yes"}
        params["Enforced"] = "Yes" if enforced else "No"
        return plan_or_run(srv, "New-GPLink", params, dry_run)

    @write_tool(mcp, "gpo", destructive_target="target")
    def gpo_unlink(
        guid: str,
        target: str,
        server: str = "",
        dry_run: bool = True,
        confirm: str = "",
    ) -> dict:
        """
        Remove a GPO link from an OU/site/domain target via Remove-GPLink. DESTRUCTIVE.

        Args:
            guid: GPO GUID
            target: OU/site/domain distinguishedName (the destructive_target; pass the
                same value to `confirm` to allow non-dry-run execution)
            server: DC to run against
            dry_run: When True (default), return the planned cmdlet+params without executing
            confirm: Must equal `target` to execute a non-dry-run call

        Returns:
            Envelope with the planned or executed Remove-GPLink invocation, or a
            blocked envelope if confirm doesn't match target.
        """
        srv = _server(server)
        return plan_or_run(srv, "Remove-GPLink", {"Guid": guid, "Target": target}, dry_run)

    @write_tool(mcp, "gpo")
    def gpo_set_link_order(
        guid: str,
        target: str,
        order: int,
        server: str = "",
        dry_run: bool = True,
    ) -> dict:
        """
        Change a GPO link's precedence order via Set-GPLink.

        Args:
            guid: GPO GUID
            target: OU/site/domain distinguishedName
            order: New link order (1 = highest precedence)
            server: DC to run against
            dry_run: When True (default), return the planned cmdlet+params without executing

        Returns:
            Envelope with the planned or executed Set-GPLink invocation.
        """
        srv = _server(server)
        return plan_or_run(srv, "Set-GPLink", {"Guid": guid, "Target": target, "Order": order}, dry_run)

    @write_tool(mcp, "gpo")
    def gpo_set_enforced(
        guid: str,
        target: str,
        enforced: bool,
        server: str = "",
        dry_run: bool = True,
    ) -> dict:
        """
        Set a GPO link's enforced flag via Set-GPLink.

        Args:
            guid: GPO GUID
            target: OU/site/domain distinguishedName
            enforced: True to enforce the link, False to un-enforce it
            server: DC to run against
            dry_run: When True (default), return the planned cmdlet+params without executing

        Returns:
            Envelope with the planned or executed Set-GPLink invocation.
        """
        srv = _server(server)
        params = {"Guid": guid, "Target": target, "Enforced": "Yes" if enforced else "No"}
        return plan_or_run(srv, "Set-GPLink", params, dry_run)

    @write_tool(mcp, "gpo")
    def gpo_set_status(guid: str, status: str, server: str = "", dry_run: bool = True) -> dict:
        """
        Enable/disable a GPO's user and/or computer settings.

        The GroupPolicy module has no Set-GPO cmdlet; GpoStatus is a property
        setter on the object Get-GPO returns, which commits to AD immediately.
        Implemented as a registered script (no interpolation of `status` into
        script text — it travels as a protocol-level parameter).

        Args:
            guid: GPO GUID
            status: One of "AllSettingsEnabled", "UserSettingsDisabled",
                "ComputerSettingsDisabled", "AllSettingsDisabled"
            server: DC to run against
            dry_run: When True (default), return the planned invocation without executing

        Returns:
            Envelope with the planned or executed status change.
        """
        srv = _server(server)
        params = {"Guid": guid, "Status": status}
        if dry_run:
            return envelope(data={"dry_run": True, "script": "gpo_set_status", "parameters": params}, target_server=srv)
        data = run_script(srv, "gpo_set_status", params)
        return envelope(data={"dry_run": False, "script": "gpo_set_status", "result": data}, target_server=srv)

    @write_tool(mcp, "gpo")
    def gpo_set_permissions(
        guid: str,
        trustee: str,
        permission_level: str,
        target_type: str = "User",
        server: str = "",
        dry_run: bool = True,
    ) -> dict:
        """
        Set a delegation ACE on a GPO via Set-GPPermission.

        Args:
            guid: GPO GUID
            trustee: Trustee name (user/group/computer)
            permission_level: One of "GpoRead", "GpoApply", "GpoEdit",
                "GpoEditDeleteModifySecurity", "GpoCustom", "None"
            target_type: "User" or "Group" or "Computer" (Set-GPPermission -TargetType)
            server: DC to run against
            dry_run: When True (default), return the planned cmdlet+params without executing

        Returns:
            Envelope with the planned or executed Set-GPPermission invocation.
        """
        srv = _server(server)
        params = {
            "Guid": guid,
            "TargetName": trustee,
            "TargetType": target_type,
            "PermissionLevel": permission_level,
        }
        return plan_or_run(srv, "Set-GPPermission", params, dry_run)

    @write_tool(mcp, "gpo")
    def gpo_backup(
        guid: str,
        backup_dir: str,
        comment: str = "",
        server: str = "",
        dry_run: bool = True,
    ) -> dict:
        """
        Back up a GPO to a filesystem path via Backup-GPO.

        Args:
            guid: GPO GUID
            backup_dir: Path (reachable from `server`) to write the backup to
            comment: Optional backup comment
            server: DC to run against
            dry_run: When True (default), return the planned cmdlet+params without executing

        Returns:
            Envelope with the planned or executed Backup-GPO invocation.
        """
        srv = _server(server)
        params = {"Guid": guid, "Path": backup_dir}
        if comment:
            params["Comment"] = comment
        return plan_or_run(srv, "Backup-GPO", params, dry_run)

    @write_tool(mcp, "gpo", destructive_target="guid")
    def gpo_restore(
        guid: str,
        backup_dir: str,
        backup_id: str = "",
        server: str = "",
        dry_run: bool = True,
        confirm: str = "",
    ) -> dict:
        """
        Restore a GPO from a prior backup via Restore-GPO. DESTRUCTIVE (overwrites
        the GPO's current settings).

        Args:
            guid: GPO GUID to restore (the destructive_target; pass the same
                value to `confirm` to allow non-dry-run execution)
            backup_dir: Path (reachable from `server`) containing the backup
            backup_id: Specific backup GUID (latest for this GPO if empty)
            server: DC to run against
            dry_run: When True (default), return the planned cmdlet+params without executing
            confirm: Must equal `guid` to execute a non-dry-run call

        Returns:
            Envelope with the planned or executed Restore-GPO invocation, or a
            blocked envelope if confirm doesn't match guid.
        """
        srv = _server(server)
        params = {"Guid": guid, "Path": backup_dir}
        if backup_id:
            params["BackupId"] = backup_id
        return plan_or_run(srv, "Restore-GPO", params, dry_run)

    @write_tool(mcp, "gpo", destructive_target="guid")
    def gpo_import(
        guid: str,
        backup_dir: str,
        backup_id: str = "",
        server: str = "",
        dry_run: bool = True,
        confirm: str = "",
    ) -> dict:
        """
        Import settings from a GPO backup into an existing (different) GPO via Import-GPO.

        DESTRUCTIVE: Import-GPO overwrites the target GPO's current settings from
        the backup, exactly like gpo_restore — so it carries the same guid/confirm
        guard.

        Args:
            guid: Target GPO GUID to import settings into (the destructive_target;
                pass the same value to `confirm` to allow non-dry-run execution)
            backup_dir: Path (reachable from `server`) containing the backup
            backup_id: Specific backup GUID to import (required; this tool
                does not scan backup_dir for a "latest" backup)
            server: DC to run against
            dry_run: When True (default), return the planned cmdlet+params without executing
            confirm: Must equal `guid` to execute a non-dry-run call

        Returns:
            Envelope with the planned or executed Import-GPO invocation, or a
            blocked envelope if confirm doesn't match guid.
        """
        if not backup_id:
            raise ValueError("gpo_import requires backup_id (no backup auto-discovery)")
        srv = _server(server)
        params = {"TargetGuid": guid, "Path": backup_dir, "BackupId": backup_id}
        return plan_or_run(srv, "Import-GPO", params, dry_run)

    @write_tool(mcp, "gpo", destructive_target="guid")
    def gpo_delete(guid: str, server: str = "", dry_run: bool = True, confirm: str = "") -> dict:
        """
        Delete a GPO via Remove-GPO. DESTRUCTIVE.

        Args:
            guid: GPO GUID to delete (the destructive_target; pass the same
                value to `confirm` to allow non-dry-run execution)
            server: DC to run against
            dry_run: When True (default), return the planned cmdlet+params without executing
            confirm: Must equal `guid` to execute a non-dry-run call

        Returns:
            Envelope with the planned or executed Remove-GPO invocation, or a
            blocked envelope if confirm doesn't match guid.
        """
        srv = _server(server)
        return plan_or_run(srv, "Remove-GPO", {"Guid": guid}, dry_run)
