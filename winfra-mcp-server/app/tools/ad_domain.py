"""AD namespace tools (live-domain, PSRP-backed): users, groups, computers, OUs.

Uses the ActiveDirectory PowerShell module on DCs (Server 2016+). Reads are
side-effect free. Writes are gated per ``docs/CONTRACT.md`` and always
single-target.
"""

from __future__ import annotations

import re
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
from app.remoting.executor import dc_list_cache_age

allow_cmdlets(
    {
        "Get-ADUser",
        "Get-ADGroup",
        "Get-ADGroupMember",
        "Get-ADPrincipalGroupMembership",
        "Get-ADComputer",
        "Get-ADOrganizationalUnit",
        "Get-ADObject",
        "Get-ADDomain",
        "Get-ADForest",
        "Get-ADDefaultDomainPasswordPolicy",
        "Get-ADFineGrainedPasswordPolicy",
        "Get-ADTrust",
        "Search-ADAccount",
        "Get-ADReplicationPartnerMetadata",
        "New-ADUser",
        "Enable-ADAccount",
        "Disable-ADAccount",
        "Unlock-ADAccount",
        "Set-ADAccountPassword",
        "Add-ADGroupMember",
        "Remove-ADGroupMember",
        "Remove-ADUser",
    }
)

# name_filter is spliced (as a bound script parameter, never string-concatenated
# into the outer script source) into a "Name -like '<value>'" AD -Filter
# expression *inside* the registered script body. Restrict to a safe charset so
# a value can't contain a stray quote and break out of that expression.
_SAFE_NAME_FILTER_RE = re.compile(r"^[A-Za-z0-9 _.*-]*$")


def _target(server: str) -> str:
    return server or config.settings.default_server


def _check_name_filter(name_filter: str) -> str | None:
    """Return an error message if name_filter uses disallowed characters, else None."""
    if name_filter and not _SAFE_NAME_FILTER_RE.match(name_filter):
        return (
            "name_filter may only contain letters, digits, spaces, '.', '_', '-', '*' "
            f"(got {name_filter!r})"
        )
    return None


# LDAP matching-rule OIDs. userAccountControl is a bitmask, so plain equality
# ("userAccountControl=2") matches only accounts whose flags sum to exactly that
# value - almost never what was meant, and it returns 0 rows, which is
# indistinguishable from "no such accounts exist".
_BITWISE_RULE_OIDS = (
    "1.2.840.113556.1.4.803",   # LDAP_MATCHING_RULE_BIT_AND
    "1.2.840.113556.1.4.804",   # LDAP_MATCHING_RULE_BIT_OR
    "1.2.840.113556.1.4.1941",  # LDAP_MATCHING_RULE_IN_CHAIN (nested group membership)
)


def _empty_result_hint(ldap_filter: str) -> str:
    """Explain a zero-row ad_search: a wrong filter and "none exist" look identical."""
    low = ldap_filter.lower()
    if "useraccountcontrol" in low and not any(oid in ldap_filter for oid in _BITWISE_RULE_OIDS):
        return (
            "0 matches. userAccountControl is a BITMASK - plain equality matches only accounts "
            "whose flags sum to exactly that number. Use the bitwise-AND rule instead: disabled "
            "(userAccountControl:1.2.840.113556.1.4.803:=2), password-never-expires (...:=65536), "
            "smartcard-required (...:=262144), trusted-for-delegation (...:=524288). Negate with "
            "(!(userAccountControl:1.2.840.113556.1.4.803:=2)) for enabled accounts."
        )
    if "memberof" in low and not any(oid in ldap_filter for oid in _BITWISE_RULE_OIDS):
        return (
            "0 matches. memberOf is direct membership only - nested groups do not match. For a "
            "recursive search use (memberOf:1.2.840.113556.1.4.1941:=<group DN>)."
        )
    return (
        "0 matches. A wrong filter and \"nothing exists\" are indistinguishable here - confirm the "
        "filter before reporting none exist (e.g. drop a clause, or cross-check with ad_count)."
    )


# ---------------------------------------------------------------------------
# Registered scripts (fixed body, params travel protocol-level). Used wherever
# we need Select-Object shaping or a Get-AD*Member pipe so only clean, curated
# JSON crosses the wire instead of raw AD objects (SIDs, property collections).
# ---------------------------------------------------------------------------

register_script(
    "ad_list_users",
    """
param([string]$NameFilter, [string]$SearchBase, [switch]$Full)
$adFilter = if ($NameFilter) { "Name -like '$NameFilter'" } else { "*" }
$p = @{ Filter = $adFilter }
if ($SearchBase) { $p.SearchBase = $SearchBase }
# DistinguishedName is the largest per-row field (measured 12% of the payload) and
# is only needed to act on an object; SamAccountName identifies it for any lookup.
$fields = @('SamAccountName','Name','UserPrincipalName','Enabled','mail','LastLogonDate','whenCreated')
if ($Full) { $fields += 'DistinguishedName' }
Get-ADUser @p -Properties mail, LastLogonDate, whenCreated |
    Select-Object $fields |
    ConvertTo-Json -Depth 3 -Compress
""",
)

register_script(
    "ad_get_user",
    """
param([string]$Identity)
# LockedOut/lockoutTime/BadPwdCount were absent from -Properties, so "is X locked
# out?" returned no field at all and absence read as "not locked out".
# lockoutTime and BadPwdCount are per-DC (not replicated) - see the docstring.
Get-ADUser -Identity $Identity -Properties mail, LastLogonDate, lastLogon, whenCreated,
        Description, MemberOf, LockedOut, lockoutTime, BadPwdCount, PasswordLastSet,
        PasswordExpired, PasswordNeverExpires, AccountExpirationDate, ServicePrincipalName |
    Select-Object SamAccountName, Name, UserPrincipalName, Enabled, DistinguishedName, mail,
        LastLogonDate, whenCreated, Description, MemberOf, LockedOut, BadPwdCount,
        PasswordLastSet, PasswordExpired, PasswordNeverExpires, AccountExpirationDate,
        @{n='lockoutTimeUtc';e={ if ($_.lockoutTime -and $_.lockoutTime -gt 0) { [datetime]::FromFileTimeUtc($_.lockoutTime).ToString('o') } else { $null } }},
        @{n='lastLogonThisDcUtc';e={ if ($_.lastLogon -and $_.lastLogon -gt 0) { [datetime]::FromFileTimeUtc($_.lastLogon).ToString('o') } else { $null } }},
        @{n='spnCount';e={ if ($_.ServicePrincipalName) { @($_.ServicePrincipalName).Count } else { 0 } }} |
    ConvertTo-Json -Depth 4 -Compress
""",
)

register_script(
    "ad_list_groups",
    """
param([string]$NameFilter, [switch]$Full)
$adFilter = if ($NameFilter) { "Name -like '$NameFilter'" } else { "*" }
# GroupScope/GroupCategory are enums; ConvertTo-Json rendered them as bare ints
# ("GroupScope": 0), which a caller cannot interpret. [string] gives the name.
# DistinguishedName is the single largest field (2,490 B of an 8,993 B page of 50)
# and is only needed when the caller will act on the object, so it is opt-in.
Get-ADGroup -Filter $adFilter | ForEach-Object {
    $row = [ordered]@{
        SamAccountName = $_.SamAccountName
        Name           = $_.Name
        GroupScope     = [string]$_.GroupScope
        GroupCategory  = [string]$_.GroupCategory
    }
    if ($Full) { $row.DistinguishedName = $_.DistinguishedName }
    [pscustomobject]$row
} | ConvertTo-Json -Depth 3 -Compress
""",
)

register_script(
    "ad_get_group",
    """
param([string]$Identity)
$group = Get-ADGroup -Identity $Identity -Properties Description |
    Select-Object SamAccountName, Name, GroupScope, GroupCategory, DistinguishedName, Description
# Direct members AND the recursive expansion: without -Recursive, users nested via
# a child group were silently missing from e.g. the Domain Admins roster.
$direct = @(Get-ADGroupMember -Identity $Identity | Select-Object SamAccountName, Name, ObjectClass, DistinguishedName)
$effective = @()
try {
    $effective = @(Get-ADGroupMember -Identity $Identity -Recursive |
        Select-Object SamAccountName, Name, ObjectClass, DistinguishedName)
} catch {
    $effective = $null   # surfaced as null so the caller knows it is unknown, not empty
}
[ordered]@{
    group = $group
    members = $direct
    membersRecursive = $effective
    directCount = $direct.Count
    # $null -ne $x, NOT $x -ne $null: PowerShell treats the latter as a FILTER
    # over the collection, so for an empty group @() -ne $null returns @(),
    # which is falsy -- and recursiveCount came back null ("expansion failed")
    # for a group that simply has no members. That defeated the exact
    # unknown-vs-empty distinction the catch block above sets out to make.
    recursiveCount = if ($null -ne $effective) { $effective.Count } else { $null }
} | ConvertTo-Json -Depth 4 -Compress
""",
)

register_script(
    "ad_user_memberof",
    """
param([string]$Identity)
@(Get-ADPrincipalGroupMembership -Identity $Identity | Select-Object SamAccountName, Name, DistinguishedName) |
    ConvertTo-Json -Depth 3 -Compress
""",
)

register_script(
    "ad_list_computers",
    """
param([string]$NameFilter, [string]$SearchBase, [switch]$Full)
$adFilter = if ($NameFilter) { "Name -like '$NameFilter'" } else { "*" }
$p = @{ Filter = $adFilter }
if ($SearchBase) { $p.SearchBase = $SearchBase }
$fields = @('SamAccountName','Name','DNSHostName','OperatingSystem','Enabled','LastLogonDate')
if ($Full) { $fields += 'DistinguishedName' }
Get-ADComputer @p -Properties OperatingSystem, LastLogonDate, DNSHostName |
    Select-Object $fields |
    ConvertTo-Json -Depth 3 -Compress
""",
)

register_script(
    "ad_list_ous",
    """
param([string]$SearchBase)
$p = @{ Filter = "*" }
if ($SearchBase) { $p.SearchBase = $SearchBase }
Get-ADOrganizationalUnit @p | Select-Object Name, DistinguishedName | ConvertTo-Json -Depth 3 -Compress
""",
)

# Password never touches the outer script text: bound as a real PSRP string
# parameter, converted to a SecureString server-side (Set-ADAccountPassword's
# -NewPassword is SecureString-typed; PowerShell won't coerce a plain string).
register_script(
    "ad_reset_user_password",
    """
param([string]$Identity, [string]$NewPassword)
$secure = ConvertTo-SecureString -String $NewPassword -AsPlainText -Force
Set-ADAccountPassword -Identity $Identity -Reset -NewPassword $secure -ErrorAction Stop
[ordered]@{ reset = $true; identity = $Identity } | ConvertTo-Json -Depth 2 -Compress
""",
)


# ad_count: counts are computed on the DC and never paginated. Counting rows in
# a paged list answered "how many users?" with the page size, which changed with
# every call's limit — the population never changed, the page did.
register_script(
    "ad_object_counts",
    """
param([string]$SearchBase)
$scope = @{}
if ($SearchBase) { $scope['SearchBase'] = $SearchBase }
$users = @(Get-ADUser -Filter * -Properties Enabled @scope)
$computers = @(Get-ADComputer -Filter * -Properties Enabled @scope)
$groups = @(Get-ADGroup -Filter * @scope)
[pscustomobject]@{
    users            = $users.Count
    usersEnabled     = @($users | Where-Object { $_.Enabled }).Count
    usersDisabled    = @($users | Where-Object { -not $_.Enabled }).Count
    computers        = $computers.Count
    computersEnabled = @($computers | Where-Object { $_.Enabled }).Count
    groups           = $groups.Count
    searchBase       = if ($SearchBase) { $SearchBase } else { "(entire domain)" }
} | ConvertTo-Json -Depth 3 -Compress
""",
)


register_script(
    "ad_password_policy",
    """
$default = Get-ADDefaultDomainPasswordPolicy |
    Select-Object LockoutThreshold, LockoutDuration, LockoutObservationWindow,
        MinPasswordLength, MaxPasswordAge, MinPasswordAge, PasswordHistoryCount, ComplexityEnabled
$fgpp = @()
try {
    # Not every domain has fine-grained password policies configured - absence of
    # the feature (or of permission to read it) is not an error, so it degrades to [].
    $fgpp = @(Get-ADFineGrainedPasswordPolicy -Filter * |
        Select-Object Name, Precedence, LockoutThreshold, LockoutDuration, LockoutObservationWindow,
            MinPasswordLength, MaxPasswordAge, MinPasswordAge, PasswordHistoryCount, ComplexityEnabled,
            AppliesTo)
} catch {
    $fgpp = @()
}
[ordered]@{
    default = $default
    fineGrained = $fgpp
} | ConvertTo-Json -Depth 4 -Compress
""",
)

register_script(
    "ad_stale_accounts",
    """
param([string]$Kind, [int]$Days)
$span = New-TimeSpan -Days $Days
$rows = if ($Kind -eq 'computers') {
    @(Search-ADAccount -AccountInactive -TimeSpan $span -ComputersOnly)
} else {
    @(Search-ADAccount -AccountInactive -TimeSpan $span -UsersOnly)
}
$rows | Select-Object SamAccountName, Name, Enabled, LastLogonDate, DistinguishedName |
    ConvertTo-Json -Depth 3 -Compress
""",
)

register_script(
    "ad_fsmo_roles",
    """
$domain = Get-ADDomain
$forest = Get-ADForest
[ordered]@{
    PDCEmulator          = $domain.PDCEmulator
    RIDMaster            = $domain.RIDMaster
    InfrastructureMaster = $domain.InfrastructureMaster
    SchemaMaster         = $forest.SchemaMaster
    DomainNamingMaster   = $forest.DomainNamingMaster
    DomainMode           = $domain.DomainMode.ToString()
    ForestMode           = $forest.ForestMode.ToString()
} | ConvertTo-Json -Depth 2 -Compress
""",
)

register_script(
    "ad_list_sites",
    """
$sites = @(Get-ADReplicationSite -Filter * | Select-Object Name, Description, DistinguishedName)
$subnets = @(Get-ADReplicationSubnet -Filter * |
    Select-Object Name, @{n='Site';e={ if ($_.Site) { $_.Site.ToString() } }}, Description, DistinguishedName)
$siteLinks = @(Get-ADReplicationSiteLink -Filter * |
    Select-Object Name, Cost, ReplicationFrequencyInMinutes, SitesIncluded, DistinguishedName)
$siteNamesWithSubnet = @($subnets | Where-Object { $_.Site } | ForEach-Object {
    ($_.Site -split ',')[0] -replace '^CN=', ''
}) | Select-Object -Unique
$subnetsWithoutSite = @($subnets | Where-Object { -not $_.Site } | ForEach-Object { $_.Name })
$sitesWithoutSubnet = @($sites | Where-Object { $_.Name -notin $siteNamesWithSubnet } | ForEach-Object { $_.Name })
[ordered]@{
    sites              = $sites
    subnets            = $subnets
    siteLinks          = $siteLinks
    subnetsWithoutSite = $subnetsWithoutSite
    sitesWithoutSubnet = $sitesWithoutSubnet
} | ConvertTo-Json -Depth 4 -Compress
""",
)


def register_ad_domain_tools(mcp):
    """Register read-only AD tools (users, groups, computers, OUs)."""

    @mcp.tool()
    def ad_count(search_base: str = "", server: str = "") -> dict:
        """Exact counts of users / computers / groups in the domain (or one OU).

        Use this for ANY "how many ..." question. Do NOT count the rows returned
        by ad_list_users/ad_list_computers/ad_list_groups: those are paginated
        (capped by MCP_MAX_RESULTS), so their length is a page size, not a
        population. Counts here are computed on the DC and are never paginated.

        Args:
            search_base: Optional OU distinguishedName to count within;
                empty counts the whole domain.
            server: DC to query; defaults to config.settings.default_server.

        Returns:
            Envelope whose data holds users/usersEnabled/usersDisabled,
            computers/computersEnabled, groups, and the searchBase used.
        """
        target = _target(server)
        try:
            data = run_script(target, "ad_object_counts", {"SearchBase": search_base})
        except RemotingError as exc:
            return envelope(data=None, target_server=target, errors=[exc.to_dict()])
        return envelope(data=data, target_server=target)

    @mcp.tool()
    def ad_list_users(
        name_filter: str = "",
        search_base: str = "",
        server: str = "",
        limit: int = 0,
        offset: int = 0,
        response_format: Literal["concise", "full"] = "concise",
    ) -> dict:
        """List AD users, optionally filtered by name and/or OU.

        LastLogonDate is replicated only every ~9-14 days by design, so it is a
        "no later than" bound, not an exact last-logon time. Do not count rows
        to answer "how many users" - use ad_count.

        Args:
            name_filter: Optional "Name -like" substring/wildcard match, safe
                charset only (letters, digits, space, . _ - *); empty = all users.
            search_base: Optional SearchBase (OU distinguished name) to scope the search.
            server: Target DC; defaults to config.settings.default_server.
            limit: Max rows to return (0 = server default).
            offset: Row offset for pagination.
            response_format: "concise" (default) omits DistinguishedName, the
                largest per-row field; SamAccountName identifies a user for any
                follow-up lookup. Use "full" when you need the DN to act on the object.

        Returns:
            Envelope with a paged list of curated user fields.
        """
        target = _target(server)
        err = _check_name_filter(name_filter)
        if err:
            return envelope(data=[], target_server=target,
                             errors=[{"server": target, "code": ErrorCode.UNSUPPORTED.value, "message": err}])
        try:
            data = as_list(run_script(target, "ad_list_users",
                                       {"NameFilter": name_filter, "SearchBase": search_base,
                                        "Full": response_format == "full"}))
        except RemotingError as exc:
            return envelope(data=[], target_server=target, errors=[exc.to_dict()])
        page, truncated = paginate(data, limit or None, offset)
        total = len(data)
        return envelope(data=page, target_server=target, truncated=truncated, total=total)

    @mcp.tool()
    def ad_get_user(identity: str, server: str = "") -> dict:
        """Get one AD user by SamAccountName, UPN, or distinguished name.

        CAVEAT - three fields describe only the DC that answered, not the domain:
        LockedOut, lockoutTimeUtc, BadPwdCount and lastLogonThisDcUtc are NOT
        replicated. An account locked out against a different DC reads as "not
        locked out" here. For a domain-wide answer use ad_locked_out_users,
        which fans out to every DC.

        LastLogonDate (lastLogonTimestamp) IS replicated, but only every ~9-14
        days by design: treat it as "logged on no later than", never as an exact
        last-logon time.

        Args:
            identity: SamAccountName, UserPrincipalName, or DistinguishedName.
            server: Target DC; defaults to config.settings.default_server.

        Returns:
            Envelope with the user's curated fields, or NotFound in errors.
        """
        target = _target(server)
        try:
            data = run_script(target, "ad_get_user", {"Identity": identity})
        except RemotingError as exc:
            return envelope(data=None, target_server=target, errors=[exc.to_dict()])
        # MemberOf collapses to a bare string for a user in exactly one group:
        # ConvertTo-Json serialises a single-element collection as a scalar (and
        # @() around it does not prevent this on Windows PowerShell 5.1). Coerce
        # to a list here so callers always get an array, single group or many.
        if isinstance(data, dict) and "MemberOf" in data:
            data["MemberOf"] = as_list(data.get("MemberOf"))
        return envelope(data=data, target_server=target)

    @mcp.tool()
    def ad_list_groups(
        name_filter: str = "",
        server: str = "",
        limit: int = 0,
        offset: int = 0,
        response_format: Literal["concise", "full"] = "concise",
    ) -> dict:
        """List AD groups, optionally filtered by name.

        Args:
            name_filter: Optional "Name -like" substring/wildcard match, safe
                charset only (letters, digits, space, . _ - *); empty = all groups.
            server: Target DC; defaults to config.settings.default_server.
            response_format: "concise" (default) omits DistinguishedName, which is
                the largest field and is only needed to act on a group; "full"
                includes it. GroupScope/GroupCategory are always returned as names
                ("DomainLocal", "Security"), not the raw enum integers.
            limit: Max rows to return (0 = server default).
            offset: Row offset for pagination.

        Returns:
            Envelope with a paged list of {SamAccountName, Name, GroupScope,
            GroupCategory, DistinguishedName}.
        """
        target = _target(server)
        err = _check_name_filter(name_filter)
        if err:
            return envelope(data=[], target_server=target,
                             errors=[{"server": target, "code": ErrorCode.UNSUPPORTED.value, "message": err}])
        try:
            data = as_list(run_script(target, "ad_list_groups", {
                "NameFilter": name_filter, "Full": response_format == "full"}))
        except RemotingError as exc:
            return envelope(data=[], target_server=target, errors=[exc.to_dict()])
        page, truncated = paginate(data, limit or None, offset)
        total = len(data)
        return envelope(data=page, target_server=target, truncated=truncated, total=total)

    @mcp.tool()
    def ad_get_group(identity: str, server: str = "") -> dict:
        """Get one AD group plus its members.

        Args:
            identity: Group SamAccountName, name, or distinguished name.
            server: Target DC; defaults to config.settings.default_server.

        Returns:
            Envelope with {"group": {...}, "members": [{SamAccountName, Name, ObjectClass, ...}]}.
        """
        target = _target(server)
        try:
            data = run_script(target, "ad_get_group", {"Identity": identity})
        except RemotingError as exc:
            return envelope(data=None, target_server=target, errors=[exc.to_dict()])
        return envelope(data=data, target_server=target)

    @mcp.tool()
    def ad_user_memberof(identity: str, server: str = "") -> dict:
        """List a user's group memberships (Get-ADPrincipalGroupMembership).

        Args:
            identity: User SamAccountName, UPN, or distinguished name.
            server: Target DC; defaults to config.settings.default_server.

        Returns:
            Envelope with a list of {SamAccountName, Name, DistinguishedName}.
        """
        target = _target(server)
        try:
            data = as_list(run_script(target, "ad_user_memberof", {"Identity": identity}))
        except RemotingError as exc:
            return envelope(data=[], target_server=target, errors=[exc.to_dict()])
        return envelope(data=data, target_server=target)

    @mcp.tool()
    def ad_list_computers(
        name_filter: str = "",
        search_base: str = "",
        server: str = "",
        limit: int = 0,
        offset: int = 0,
        response_format: Literal["concise", "full"] = "concise",
    ) -> dict:
        """List AD computer objects, optionally filtered by name and/or OU.

        LastLogonDate is replicated only every ~9-14 days by design, so it is a
        "no later than" bound, not an exact last-logon time. Do not count rows
        to answer "how many computers" - use ad_count.

        Args:
            name_filter: Optional "Name -like" substring/wildcard match, safe
                charset only (letters, digits, space, . _ - *); empty = all computers.
            search_base: Optional SearchBase (OU distinguished name) to scope the search.
            server: Target DC; defaults to config.settings.default_server.
            limit: Max rows to return (0 = server default).
            offset: Row offset for pagination.

            response_format: "concise" (default) omits DistinguishedName, the
                largest per-row field. Use "full" when you need the DN.

        Returns:
            Envelope with a paged list of {SamAccountName, Name, DNSHostName,
            OperatingSystem, Enabled, LastLogonDate} plus DistinguishedName when
            response_format="full".
        """
        target = _target(server)
        err = _check_name_filter(name_filter)
        if err:
            return envelope(data=[], target_server=target,
                             errors=[{"server": target, "code": ErrorCode.UNSUPPORTED.value, "message": err}])
        try:
            data = as_list(run_script(target, "ad_list_computers",
                                       {"NameFilter": name_filter, "SearchBase": search_base,
                                        "Full": response_format == "full"}))
        except RemotingError as exc:
            return envelope(data=[], target_server=target, errors=[exc.to_dict()])
        page, truncated = paginate(data, limit or None, offset)
        total = len(data)
        return envelope(data=page, target_server=target, truncated=truncated, total=total)

    @mcp.tool()
    def ad_list_ous(search_base: str = "", server: str = "", limit: int = 0, offset: int = 0) -> dict:
        """List organizational units.

        Args:
            search_base: Optional SearchBase (parent OU distinguished name) to scope the search.
            server: Target DC; defaults to config.settings.default_server.
            limit: Max rows to return (0 = server default).
            offset: Row offset for pagination.

        Returns:
            Envelope with a paged list of {Name, DistinguishedName}.
        """
        target = _target(server)
        try:
            data = as_list(run_script(target, "ad_list_ous", {"SearchBase": search_base}))
        except RemotingError as exc:
            return envelope(data=[], target_server=target, errors=[exc.to_dict()])
        page, truncated = paginate(data, limit or None, offset)
        total = len(data)
        return envelope(data=page, target_server=target, truncated=truncated, total=total)

    @mcp.tool()
    def ad_search(
        ldap_filter: str,
        search_base: str = "",
        properties: list[str] | str | None = None,
        server: str = "",
        limit: int = 0,
        offset: int = 0,
    ) -> dict:
        """Generic AD object search (Get-ADObject -LDAPFilter).

        The LDAP filter travels as a bound -LDAPFilter parameter at the PSRP
        protocol level (never interpolated into script text), so arbitrary
        caller-supplied filter text is safe here.

        A zero-row result is NOT proof that nothing matches - a wrong filter
        returns the same empty page. When total is 0 the envelope carries a
        "hint" naming the likely cause; read it before answering "there are none".

        userAccountControl is a bitmask and needs the bitwise-AND matching rule,
        not equality:
            disabled                (userAccountControl:1.2.840.113556.1.4.803:=2)
            enabled              (!(userAccountControl:1.2.840.113556.1.4.803:=2))
            password never expires  (userAccountControl:1.2.840.113556.1.4.803:=65536)
            smartcard required      (userAccountControl:1.2.840.113556.1.4.803:=262144)
            trusted for delegation  (userAccountControl:1.2.840.113556.1.4.803:=524288)
        Nested group membership needs the IN_CHAIN rule:
            (memberOf:1.2.840.113556.1.4.1941:=CN=Grp,OU=X,DC=corp,DC=local)
        Real users (not computers) are (&(objectCategory=person)(objectClass=user)).

        Args:
            ldap_filter: Raw LDAP filter, e.g. "(&(objectClass=user)(mail=*))".
            search_base: Optional SearchBase distinguished name to scope the search.
            properties: Optional extra property names. Accepts a list or a
                comma-separated string ("cn,dNSHostName") — models routinely
                emit the bare form and it used to fail JSON validation.
            server: Target DC; defaults to config.settings.default_server.
            limit: Max rows to return (0 = server default).
            offset: Row offset for pagination.

        Returns:
            Envelope with a paged list of matching AD objects.
        """
        target = _target(server)
        params: dict = {"LDAPFilter": ldap_filter}
        if search_base:
            params["SearchBase"] = search_base
        if properties:
            params["Properties"] = (
                [p.strip() for p in properties.split(",") if p.strip()]
                if isinstance(properties, str) else properties
            )
        try:
            data = as_list(run_cmdlet(target, "Get-ADObject", params))
        except RemotingError as exc:
            return envelope(data=[], target_server=target, errors=[exc.to_dict()])
        page, truncated = paginate(data, limit or None, offset)
        total = len(data)
        out = envelope(data=page, target_server=target, truncated=truncated, total=total)
        if total == 0:
            out["hint"] = _empty_result_hint(ldap_filter)
        return out

    @mcp.tool()
    def ad_whoami_domain(server: str = "") -> dict:
        """Quick sanity/context summary of the domain (Get-ADDomain).

        Args:
            server: Target DC; defaults to config.settings.default_server.

        Returns:
            Envelope with DNSRoot, NetBIOSName, DomainMode, DistinguishedName, the
            domain FSMO role holders (PDCEmulator/RIDMaster/InfrastructureMaster)
            and domain_controllers (name, site, isGlobalCatalog). ``dc_count`` is
            an inventory count from this DC's view of the Configuration NC — it is
            NOT a reachability or replication-health check.
        """
        target = _target(server)
        errors = []
        summary: dict = {}
        try:
            domain = run_cmdlet(target, "Get-ADDomain")
            # Get-ADDomain already returns the FSMO holders in its default property
            # set; the old summary fetched them and threw them away.
            summary = {
                "DNSRoot": domain.get("DNSRoot") if domain else None,
                "NetBIOSName": domain.get("NetBIOSName") if domain else None,
                "DomainMode": domain.get("DomainMode") if domain else None,
                "DistinguishedName": domain.get("DistinguishedName") if domain else None,
                "PDCEmulator": domain.get("PDCEmulator") if domain else None,
                "RIDMaster": domain.get("RIDMaster") if domain else None,
                "InfrastructureMaster": domain.get("InfrastructureMaster") if domain else None,
            }
        except RemotingError as exc:
            errors.append(exc.to_dict())
        try:
            dcs = list_domain_controllers(target, detailed=True)
            summary["domain_controllers"] = dcs
            summary["dc_count"] = len(dcs)
        except RemotingError as exc:
            errors.append(exc.to_dict())
        return envelope(data=summary, target_server=target, errors=errors)

    @mcp.tool()
    def ad_password_policy(server: str = "") -> dict:
        """Domain password/lockout policy - use this instead of assuming Windows defaults.

        Includes the default domain policy AND any fine-grained password
        policies (FGPP) that override it for specific users/groups; a domain
        can look "weak" from the default alone while a FGPP tightens it for
        privileged accounts (or vice versa).

        Args:
            server: Target DC; defaults to config.settings.default_server.

        Returns:
            Envelope with {"default": {...}, "fineGrained": [...]}. fineGrained
            is [] on domains with no FGPP configured (not an error).
        """
        target = _target(server)
        try:
            data = run_script(target, "ad_password_policy")
        except RemotingError as exc:
            return envelope(data=None, target_server=target, errors=[exc.to_dict()])
        return envelope(data=data, target_server=target)

    @mcp.tool()
    def ad_locked_out_users(server: str = "", limit: int = 0, offset: int = 0) -> dict:
        """Currently locked-out AD accounts, merged across every DC.

        lockoutTime is NOT a replicated attribute - only the DC that processed
        the failed logons knows about it. Querying a single DC (or the PDCe
        alone) can miss an account locked out against a different DC, so this
        fans out Search-ADAccount -LockedOut to every domain controller and
        merges the results, deduplicating by SamAccountName and recording
        every DC that reported the account as locked out.

        Args:
            server: Only used to resolve the DC list; defaults to config.settings.default_server.
            limit: Max rows to return (0 = server default).
            offset: Row offset for pagination.

        Returns:
            Envelope with a paged list of {SamAccountName, Name, DistinguishedName,
            lockedOutOn: [dc, ...]}. Per-DC failures land in errors.
        """
        target = _target(server)
        try:
            dcs = list_domain_controllers(target)
        except RemotingError as exc:
            return envelope(data=[], target_server=target, errors=[exc.to_dict()])

        def probe(dc):
            return as_list(run_cmdlet(dc, "Search-ADAccount", {"LockedOut": True}))

        results, errors = fan_out(dcs, probe)
        merged: dict[str, dict] = {}
        for dc, rows in results.items():
            for row in rows:
                sam = row.get("SamAccountName")
                if not sam:
                    continue
                if sam not in merged:
                    merged[sam] = {
                        "SamAccountName": sam,
                        "Name": row.get("Name"),
                        "DistinguishedName": row.get("DistinguishedName"),
                        "lockedOutOn": [],
                    }
                merged[sam]["lockedOutOn"].append(dc)
        data = list(merged.values())
        page, truncated = paginate(data, limit or None, offset)
        return envelope(data=page, target_server=dcs, truncated=truncated, errors=errors, total=len(data), dc_list_age_s=dc_list_cache_age())

    @mcp.tool()
    def ad_stale_accounts(
        days: int = 90,
        kind: str = "users",
        server: str = "",
        limit: int = 0,
        offset: int = 0,
    ) -> dict:
        """Accounts (users or computers) inactive for at least ``days``.

        WARNING: inactivity here is derived from lastLogonTimestamp, which is
        replicated only every ~9-14 days by design (not on every logon). A
        ``days`` value below ~14 is unreliable - it can both miss recently
        inactive accounts and flag accounts that logged on within the window
        but haven't replicated yet.

        Args:
            days: Inactivity threshold in days (default 90).
            kind: "users" or "computers".
            server: Target DC; defaults to config.settings.default_server.
            limit: Max rows to return (0 = server default).
            offset: Row offset for pagination.

        Returns:
            Envelope with a paged list of {SamAccountName, Name, Enabled,
            LastLogonDate, DistinguishedName}.
        """
        target = _target(server)
        if kind not in ("users", "computers"):
            return envelope(
                data=[], target_server=target,
                errors=[{"server": target, "code": ErrorCode.UNSUPPORTED.value,
                         "message": f"kind must be 'users' or 'computers' (got {kind!r})"}],
            )
        try:
            data = as_list(run_script(target, "ad_stale_accounts", {"Kind": kind, "Days": days}))
        except RemotingError as exc:
            return envelope(data=[], target_server=target, errors=[exc.to_dict()])
        page, truncated = paginate(data, limit or None, offset)
        return envelope(data=page, target_server=target, truncated=truncated, total=len(data))

    @mcp.tool()
    def ad_fsmo_roles(server: str = "") -> dict:
        """All five FSMO role holders plus domain/forest functional levels.

        Args:
            server: Target DC; defaults to config.settings.default_server.

        Returns:
            Envelope with PDCEmulator, RIDMaster, InfrastructureMaster (domain-level,
            from Get-ADDomain), SchemaMaster, DomainNamingMaster (forest-level, from
            Get-ADForest), plus DomainMode and ForestMode.
        """
        target = _target(server)
        try:
            data = run_script(target, "ad_fsmo_roles")
        except RemotingError as exc:
            return envelope(data=None, target_server=target, errors=[exc.to_dict()])
        return envelope(data=data, target_server=target)

    @mcp.tool()
    def ad_list_sites(server: str = "") -> dict:
        """AD Sites and Services replication topology: sites, subnets, site links.

        A subnet not mapped to any site (or a site with no subnet mapped to it)
        sends clients to the wrong/nearest-by-luck DC instead of a local one -
        this flags both misconfigurations.

        Args:
            server: Target DC; defaults to config.settings.default_server.

        Returns:
            Envelope with {"sites": [...], "subnets": [...], "siteLinks": [...],
            "subnetsWithoutSite": [...], "sitesWithoutSubnet": [...]}.
        """
        target = _target(server)
        try:
            data = run_script(target, "ad_list_sites")
        except RemotingError as exc:
            return envelope(data=None, target_server=target, errors=[exc.to_dict()])
        return envelope(data=data, target_server=target)

    @mcp.tool()
    def ad_replication_status(server: str = "", limit: int = 0, offset: int = 0) -> dict:
        """AD replication partner health, fanned out across every domain controller.

        Not reachable via ad_search/LDAP - Get-ADReplicationPartnerMetadata is
        the only source for per-partition replication success/failure state.

        Args:
            server: Only used to resolve the DC list; defaults to config.settings.default_server.
            limit: Max rows to return (0 = server default).
            offset: Row offset for pagination.

        Returns:
            Envelope whose data is {"partners": [paged rows of {server, partner,
            partition, LastReplicationSuccess, LastReplicationResult,
            ConsecutiveReplicationFailures}], "failing": [rows with
            ConsecutiveReplicationFailures > 0 or LastReplicationResult != 0]}.
            Per-DC failures land in errors.
        """
        target = _target(server)
        try:
            dcs = list_domain_controllers(target)
        except RemotingError as exc:
            return envelope(data=None, target_server=target, errors=[exc.to_dict()])

        def probe(dc):
            return as_list(run_cmdlet(dc, "Get-ADReplicationPartnerMetadata",
                                       {"Target": dc, "Partition": "*"}))

        results, errors = fan_out(dcs, probe)
        rows = []
        for dc, partners in results.items():
            for p in partners:
                rows.append({
                    "server": dc,
                    "partner": p.get("Partner"),
                    "partition": p.get("Partition"),
                    "LastReplicationSuccess": p.get("LastReplicationSuccess"),
                    "LastReplicationResult": p.get("LastReplicationResult"),
                    "ConsecutiveReplicationFailures": p.get("ConsecutiveReplicationFailures"),
                })
        # `failing` used to duplicate whole partner rows that are already in
        # `partners` — on an unhealthy domain every failing pair was serialised
        # twice. Identify them instead; the detail is one lookup away in partners.
        failing = [
            {"server": r.get("server"), "partner": r.get("partner"),
             "partition": r.get("partition"),
             "consecutiveFailures": r.get("ConsecutiveReplicationFailures"),
             "lastResult": r.get("LastReplicationResult")}
            for r in rows
            if (r.get("ConsecutiveReplicationFailures") or 0) > 0 or (r.get("LastReplicationResult") or 0) != 0
        ]
        page, truncated = paginate(rows, limit or None, offset)
        data = {"partners": page, "failingCount": len(failing), "failing": failing}
        return envelope(data=data, target_server=dcs, truncated=truncated, errors=errors, total=len(rows), dc_list_age_s=dc_list_cache_age())

    @mcp.tool()
    def ad_list_trusts(server: str = "") -> dict:
        """List AD domain/forest trusts (Get-ADTrust).

        Args:
            server: Target DC; defaults to config.settings.default_server.

        Returns:
            Envelope whose data is a list of {Name/Target, TrustType, TrustDirection,
            IntraForest, SelectiveAuthentication, TrustAttributes}. An empty list
            is a valid answer - most domains have no trusts.
        """
        target = _target(server)
        try:
            data = as_list(run_cmdlet(target, "Get-ADTrust", {"Filter": "*"}))
        except RemotingError as exc:
            return envelope(data=[], target_server=target, errors=[exc.to_dict()])
        return envelope(data=data, target_server=target)


def register_ad_domain_write_tools(mcp):
    """Register gated AD write tools (invisible when the ad write gate is closed)."""

    @write_tool(mcp, "ad")
    def ad_create_user(
        sam_account_name: str,
        name: str,
        user_principal_name: str = "",
        path: str = "",
        server: str = "",
        dry_run: bool = True,
    ) -> dict:
        """Create an AD user account (New-ADUser). Created disabled with no
        password set — use ad_reset_user_password then ad_set_user_enabled to
        activate it. Avoids passing a password through -AccountPassword here.

        Args:
            sam_account_name: SamAccountName for the new account.
            name: Display/CN name for the new account.
            user_principal_name: Optional UPN (user@domain).
            path: Optional target OU distinguished name.
            server: Target DC; defaults to config.settings.default_server.
            dry_run: When True (default), only returns the planned invocation.

        Returns:
            Envelope with the planned or executed cmdlet call.
        """
        target = _target(server)
        params: dict = {"SamAccountName": sam_account_name, "Name": name, "Enabled": False}
        if user_principal_name:
            params["UserPrincipalName"] = user_principal_name
        if path:
            params["Path"] = path
        return plan_or_run(target, "New-ADUser", params, dry_run)

    @write_tool(mcp, "ad")
    def ad_set_user_enabled(identity: str, enabled: bool = True, server: str = "", dry_run: bool = True) -> dict:
        """Enable or disable an AD user account (Enable-ADAccount / Disable-ADAccount).

        Args:
            identity: User SamAccountName, UPN, or distinguished name.
            enabled: True to enable the account, False to disable it.
            server: Target DC; defaults to config.settings.default_server.
            dry_run: When True (default), only returns the planned invocation.

        Returns:
            Envelope with the planned or executed cmdlet call.
        """
        target = _target(server)
        cmdlet = "Enable-ADAccount" if enabled else "Disable-ADAccount"
        return plan_or_run(target, cmdlet, {"Identity": identity}, dry_run)

    @write_tool(mcp, "ad")
    def ad_unlock_user(identity: str, server: str = "", dry_run: bool = True) -> dict:
        """Unlock a locked-out AD user account (Unlock-ADAccount).

        Args:
            identity: User SamAccountName, UPN, or distinguished name.
            server: Target DC; defaults to config.settings.default_server.
            dry_run: When True (default), only returns the planned invocation.

        Returns:
            Envelope with the planned or executed cmdlet call.
        """
        target = _target(server)
        return plan_or_run(target, "Unlock-ADAccount", {"Identity": identity}, dry_run)

    @write_tool(mcp, "ad")
    def ad_reset_user_password(identity: str, new_password: str, server: str = "", dry_run: bool = True) -> dict:
        """Reset an AD user's password (Set-ADAccountPassword -Reset).

        Runs via a registered server-side script (ad_reset_user_password) so
        the plain-text password is converted to a SecureString on the DC
        itself — Set-ADAccountPassword's -NewPassword parameter is
        SecureString-typed and PowerShell will not coerce a plain string.

        NOTE: new_password appears in plain text in the dry-run response
        (the planned invocation echoes its parameters) — treat dry-run output
        for this tool as sensitive, same as the executed result.

        Args:
            identity: User SamAccountName, UPN, or distinguished name.
            new_password: New plain-text password.
            server: Target DC; defaults to config.settings.default_server.
            dry_run: When True (default), only returns the planned invocation.

        Returns:
            Envelope with the planned or executed password reset.
        """
        target = _target(server)
        params = {"Identity": identity, "NewPassword": new_password}
        if dry_run:
            # Never echo the plaintext password back to the caller. The audit
            # trail redacts it (audit._is_sensitive_key), but this envelope goes
            # straight to the MCP client and any transcript middleware.
            return envelope(
                data={"dry_run": True, "script": "ad_reset_user_password",
                      "parameters": {**params, "NewPassword": "***redacted***"}},
                target_server=target,
            )
        result = run_script(target, "ad_reset_user_password", params)
        return envelope(data={"dry_run": False, "script": "ad_reset_user_password", "result": result},
                         target_server=target)

    @write_tool(mcp, "ad")
    def ad_add_group_member(group_identity: str, member_identity: str, server: str = "",
                             dry_run: bool = True) -> dict:
        """Add a member to an AD group (Add-ADGroupMember).

        Args:
            group_identity: Group SamAccountName, name, or distinguished name.
            member_identity: Member (user/group/computer) SamAccountName or distinguished name.
            server: Target DC; defaults to config.settings.default_server.
            dry_run: When True (default), only returns the planned invocation.

        Returns:
            Envelope with the planned or executed cmdlet call.
        """
        target = _target(server)
        params = {"Identity": group_identity, "Members": [member_identity]}
        return plan_or_run(target, "Add-ADGroupMember", params, dry_run)

    @write_tool(mcp, "ad", destructive_target="member_identity")
    def ad_remove_group_member(
        group_identity: str,
        member_identity: str,
        server: str = "",
        dry_run: bool = True,
        confirm: str = "",
    ) -> dict:
        """Remove a member from an AD group (destructive; Remove-ADGroupMember).

        Args:
            group_identity: Group SamAccountName, name, or distinguished name.
            member_identity: Member to remove; must equal ``confirm`` for a non-dry-run call.
            server: Target DC; defaults to config.settings.default_server.
            dry_run: When True (default), only returns the planned invocation.
            confirm: Must equal ``member_identity`` to allow a non-dry-run execution.

        Returns:
            Envelope with the planned or executed removal.
        """
        target = _target(server)
        params = {"Identity": group_identity, "Members": [member_identity], "Confirm": False}
        return plan_or_run(target, "Remove-ADGroupMember", params, dry_run)

    @write_tool(mcp, "ad", destructive_target="identity")
    def ad_delete_user(identity: str, server: str = "", dry_run: bool = True, confirm: str = "") -> dict:
        """Delete an AD user account (destructive; Remove-ADUser).

        Args:
            identity: User SamAccountName, UPN, or distinguished name; must
                equal ``confirm`` for a non-dry-run call.
            server: Target DC; defaults to config.settings.default_server.
            dry_run: When True (default), only returns the planned invocation.
            confirm: Must equal ``identity`` to allow a non-dry-run execution.

        Returns:
            Envelope with the planned or executed deletion.
        """
        target = _target(server)
        params = {"Identity": identity, "Confirm": False}
        return plan_or_run(target, "Remove-ADUser", params, dry_run)
