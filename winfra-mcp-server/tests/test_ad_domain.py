"""Tests for the AD domain namespace tools (reads + gated writes)."""

import pytest

from app import config
from app.tools import ad_domain


class FakeMCP:
    """Captures tool registrations like FastMCP."""

    def __init__(self):
        self.tools = {}

    def tool(self):
        def register(fn):
            self.tools[fn.__name__] = fn
            return fn
        return register


@pytest.fixture
def domain_settings(monkeypatch, tmp_path):
    def make(**env):
        monkeypatch.setenv("GPO_REPO_PATH", str(tmp_path))
        for k, v in env.items():
            monkeypatch.setenv(k, v)
        new = config.Settings.from_env()
        monkeypatch.setattr(config, "settings", new)
        return new
    return make


@pytest.fixture
def mcp(domain_settings):
    domain_settings(AD_DEFAULT_SERVER="dc01", AD_DC_LIST="dc01,dc02,dc03")
    m = FakeMCP()
    ad_domain.register_ad_domain_tools(m)
    return m


@pytest.fixture
def write_mcp(domain_settings):
    domain_settings(
        AD_DEFAULT_SERVER="dc01",
        AD_DC_LIST="dc01,dc02,dc03",
        MCP_ENABLE_WRITES="true",
        MCP_ENABLE_WRITES_AD="true",
    )
    m = FakeMCP()
    ad_domain.register_ad_domain_write_tools(m)
    return m


# ---------------------------------------------------------------------------
# Reads
# ---------------------------------------------------------------------------

def test_ad_list_users(mcp, monkeypatch):
    users = [{"SamAccountName": "jdoe", "Name": "Jane Doe", "Enabled": True}]

    def fake_run_script(server, name, params=None, **kw):
        assert name == "ad_list_users"
        assert params["NameFilter"] == "jdoe"
        return users

    monkeypatch.setattr(ad_domain, "run_script", fake_run_script)
    result = mcp.tools["ad_list_users"](name_filter="jdoe")
    assert result["data"] == users
    assert result["target_server"] == "dc01"


def test_ad_list_users_rejects_unsafe_name_filter(mcp):
    result = mcp.tools["ad_list_users"](name_filter="jdoe' -or 1 -eq 1")
    assert result["data"] == []
    assert result["errors"][0]["code"] == "Unsupported"


def test_ad_list_users_pagination(mcp, monkeypatch):
    users = [{"SamAccountName": f"user{i}"} for i in range(5)]
    monkeypatch.setattr(ad_domain, "run_script", lambda server, name, params=None, **kw: users)
    result = mcp.tools["ad_list_users"](limit=2, offset=1)
    assert result["data"] == users[1:3]
    assert result["truncated"] is True


def test_ad_get_user(mcp, monkeypatch):
    monkeypatch.setattr(
        ad_domain, "run_script",
        lambda server, name, params=None, **kw: {"SamAccountName": "jdoe", "Enabled": True},
    )
    result = mcp.tools["ad_get_user"](identity="jdoe")
    assert result["data"]["SamAccountName"] == "jdoe"


def test_ad_get_user_not_found(mcp, monkeypatch):
    from app.remoting import ErrorCode, RemotingError

    def fake_run_script(server, name, params=None, **kw):
        raise RemotingError(ErrorCode.NOT_FOUND, "ObjectNotFound: cannot find user", server)

    monkeypatch.setattr(ad_domain, "run_script", fake_run_script)
    result = mcp.tools["ad_get_user"](identity="ghost")
    assert result["data"] is None
    assert result["errors"][0]["code"] == "NotFound"


def test_ad_list_groups(mcp, monkeypatch):
    groups = [{"SamAccountName": "Admins", "GroupScope": "Global"}]
    monkeypatch.setattr(ad_domain, "run_script", lambda server, name, params=None, **kw: groups)
    result = mcp.tools["ad_list_groups"]()
    assert result["data"] == groups


def test_ad_list_groups_rejects_unsafe_name_filter(mcp):
    result = mcp.tools["ad_list_groups"](name_filter="Admins;rm -rf")
    assert result["data"] == []
    assert result["errors"][0]["code"] == "Unsupported"


def test_ad_get_group_with_members(mcp, monkeypatch):
    payload = {
        "group": {"SamAccountName": "Admins", "GroupScope": "Global"},
        "members": [{"SamAccountName": "jdoe", "ObjectClass": "user"}],
    }
    monkeypatch.setattr(ad_domain, "run_script", lambda server, name, params=None, **kw: payload)
    result = mcp.tools["ad_get_group"](identity="Admins")
    assert result["data"]["group"]["SamAccountName"] == "Admins"
    assert result["data"]["members"][0]["SamAccountName"] == "jdoe"


def test_ad_user_memberof(mcp, monkeypatch):
    groups = [{"SamAccountName": "Admins"}, {"SamAccountName": "Users"}]
    monkeypatch.setattr(ad_domain, "run_script", lambda server, name, params=None, **kw: groups)
    result = mcp.tools["ad_user_memberof"](identity="jdoe")
    assert result["data"] == groups


def test_ad_list_computers(mcp, monkeypatch):
    computers = [{"Name": "WKS01", "OperatingSystem": "Windows 11", "Enabled": True}]
    monkeypatch.setattr(ad_domain, "run_script", lambda server, name, params=None, **kw: computers)
    result = mcp.tools["ad_list_computers"](search_base="OU=Workstations,DC=corp,DC=local")
    assert result["data"] == computers


def test_ad_list_ous(mcp, monkeypatch):
    ous = [{"Name": "Workstations", "DistinguishedName": "OU=Workstations,DC=corp,DC=local"}]
    monkeypatch.setattr(ad_domain, "run_script", lambda server, name, params=None, **kw: ous)
    result = mcp.tools["ad_list_ous"]()
    assert result["data"] == ous


def test_ad_search_passes_ldap_filter_as_bound_param(mcp, monkeypatch):
    captured = {}

    def fake_run_cmdlet(server, cmdlet, params=None, **kw):
        captured["cmdlet"] = cmdlet
        captured["params"] = params
        return [{"Name": "jdoe", "objectClass": "user"}]

    monkeypatch.setattr(ad_domain, "run_cmdlet", fake_run_cmdlet)
    result = mcp.tools["ad_search"](ldap_filter="(&(objectClass=user)(mail=*))")
    assert captured["cmdlet"] == "Get-ADObject"
    assert captured["params"]["LDAPFilter"] == "(&(objectClass=user)(mail=*))"
    assert result["data"] == [{"Name": "jdoe", "objectClass": "user"}]


def test_ad_whoami_domain(mcp, monkeypatch):
    def fake_run_cmdlet(server, cmdlet, params=None, **kw):
        assert cmdlet == "Get-ADDomain"
        return {"DNSRoot": "corp.local", "NetBIOSName": "CORP", "DomainMode": "Windows2016Domain"}

    monkeypatch.setattr(ad_domain, "run_cmdlet", fake_run_cmdlet)
    monkeypatch.setattr(ad_domain, "list_domain_controllers",
                        lambda server=None, detailed=False: [
                            {"name": "dc01", "site": "HQ", "isGlobalCatalog": True},
                            {"name": "dc02", "site": "DR", "isGlobalCatalog": False}])
    result = mcp.tools["ad_whoami_domain"]()
    assert result["data"]["DNSRoot"] == "corp.local"
    assert result["data"]["dc_count"] == 2
    assert result["data"]["domain_controllers"][0]["isGlobalCatalog"] is True


def test_ad_password_policy_with_fgpp(mcp, monkeypatch):
    payload = {
        "default": {"LockoutThreshold": 5, "MinPasswordLength": 8, "ComplexityEnabled": True},
        "fineGrained": [{"Name": "AdminsPSO", "LockoutThreshold": 3, "MinPasswordLength": 14}],
    }
    monkeypatch.setattr(ad_domain, "run_script", lambda s, n, p=None, **kw: payload)
    result = mcp.tools["ad_password_policy"]()
    assert result["data"]["default"]["MinPasswordLength"] == 8
    assert result["data"]["fineGrained"][0]["Name"] == "AdminsPSO"


def test_ad_password_policy_without_fgpp(mcp, monkeypatch):
    payload = {"default": {"LockoutThreshold": 5}, "fineGrained": []}
    monkeypatch.setattr(ad_domain, "run_script", lambda s, n, p=None, **kw: payload)
    result = mcp.tools["ad_password_policy"]()
    assert result["data"]["fineGrained"] == []
    assert result["errors"] == []


def test_ad_locked_out_users_merges_across_dcs(mcp, monkeypatch):
    monkeypatch.setattr(ad_domain, "list_domain_controllers", lambda server=None, detailed=False: ["dc01", "dc02"])

    def fake_fan_out(servers, fn):
        results = {
            "dc01": [{"SamAccountName": "jdoe", "Name": "Jane Doe", "DistinguishedName": "CN=jdoe"}],
            "dc02": [{"SamAccountName": "jdoe", "Name": "Jane Doe", "DistinguishedName": "CN=jdoe"},
                     {"SamAccountName": "bsmith", "Name": "Bob Smith", "DistinguishedName": "CN=bsmith"}],
        }
        return results, []

    monkeypatch.setattr(ad_domain, "fan_out", fake_fan_out)
    result = mcp.tools["ad_locked_out_users"]()
    by_sam = {row["SamAccountName"]: row for row in result["data"]}
    assert set(by_sam) == {"jdoe", "bsmith"}
    assert sorted(by_sam["jdoe"]["lockedOutOn"]) == ["dc01", "dc02"]
    assert by_sam["bsmith"]["lockedOutOn"] == ["dc02"]
    assert result["total"] == 2


def test_ad_locked_out_users_reports_per_dc_errors(mcp, monkeypatch):
    monkeypatch.setattr(ad_domain, "list_domain_controllers", lambda server=None, detailed=False: ["dc01", "dc02"])

    def fake_fan_out(servers, fn):
        return {"dc01": []}, [{"server": "dc02", "code": "Timeout", "message": "unreachable"}]

    monkeypatch.setattr(ad_domain, "fan_out", fake_fan_out)
    result = mcp.tools["ad_locked_out_users"]()
    assert result["data"] == []
    assert result["errors"][0]["server"] == "dc02"


def test_ad_stale_accounts_rejects_bad_kind(mcp):
    result = mcp.tools["ad_stale_accounts"](kind="printers")
    assert result["data"] == []
    assert result["errors"][0]["code"] == "Unsupported"


def test_ad_stale_accounts_users(mcp, monkeypatch):
    rows = [{"SamAccountName": "old1", "Enabled": True, "LastLogonDate": "2025-01-01"}]

    def fake_run_script(server, name, params=None, **kw):
        assert name == "ad_stale_accounts"
        assert params == {"Kind": "users", "Days": 90}
        return rows

    monkeypatch.setattr(ad_domain, "run_script", fake_run_script)
    result = mcp.tools["ad_stale_accounts"]()
    assert result["data"] == rows
    assert result["total"] == 1


def test_ad_fsmo_roles_combines_domain_and_forest(mcp, monkeypatch):
    payload = {
        "PDCEmulator": "dc01.corp.local",
        "RIDMaster": "dc01.corp.local",
        "InfrastructureMaster": "dc01.corp.local",
        "SchemaMaster": "dc01.corp.local",
        "DomainNamingMaster": "dc01.corp.local",
        "DomainMode": "Windows2016Domain",
        "ForestMode": "Windows2016Forest",
    }
    monkeypatch.setattr(ad_domain, "run_script", lambda s, n, p=None, **kw: payload)
    result = mcp.tools["ad_fsmo_roles"]()
    assert result["data"]["SchemaMaster"] == "dc01.corp.local"
    assert result["data"]["ForestMode"] == "Windows2016Forest"


def test_ad_list_sites_flags_subnet_without_site(mcp, monkeypatch):
    payload = {
        "sites": [{"Name": "HQ"}, {"Name": "DR"}],
        "subnets": [{"Name": "10.1.0.0/16", "Site": "HQ"}, {"Name": "10.2.0.0/16", "Site": None}],
        "siteLinks": [{"Name": "HQ-DR", "Cost": 100}],
        "subnetsWithoutSite": ["10.2.0.0/16"],
        "sitesWithoutSubnet": ["DR"],
    }
    monkeypatch.setattr(ad_domain, "run_script", lambda s, n, p=None, **kw: payload)
    result = mcp.tools["ad_list_sites"]()
    assert result["data"]["subnetsWithoutSite"] == ["10.2.0.0/16"]
    assert result["data"]["sitesWithoutSubnet"] == ["DR"]


def test_ad_replication_status_computes_failing(mcp, monkeypatch):
    monkeypatch.setattr(ad_domain, "list_domain_controllers", lambda server=None, detailed=False: ["dc01", "dc02"])

    def fake_fan_out(servers, fn):
        results = {
            "dc01": [{"Partner": "dc02", "Partition": "DC=corp,DC=local",
                      "LastReplicationSuccess": "2026-07-25T00:00:00Z",
                      "LastReplicationResult": 0, "ConsecutiveReplicationFailures": 0}],
            "dc02": [{"Partner": "dc01", "Partition": "DC=corp,DC=local",
                      "LastReplicationSuccess": "2026-07-01T00:00:00Z",
                      "LastReplicationResult": 8524, "ConsecutiveReplicationFailures": 5}],
        }
        return results, []

    monkeypatch.setattr(ad_domain, "fan_out", fake_fan_out)
    result = mcp.tools["ad_replication_status"]()
    assert len(result["data"]["partners"]) == 2
    assert result["total"] == 2
    assert len(result["data"]["failing"]) == 1
    assert result["data"]["failing"][0]["server"] == "dc02"


def test_ad_list_trusts_empty_is_not_an_error(mcp, monkeypatch):
    monkeypatch.setattr(ad_domain, "run_cmdlet", lambda s, c, p=None, **kw: [])
    result = mcp.tools["ad_list_trusts"]()
    assert result["data"] == []
    assert result["errors"] == []


def test_ad_list_trusts_returns_trust_rows(mcp, monkeypatch):
    trusts = [{"Name": "partner.corp.local", "TrustType": "Uplevel", "TrustDirection": "Bidirectional",
               "IntraForest": False, "SelectiveAuthentication": True, "TrustAttributes": 32}]
    monkeypatch.setattr(ad_domain, "run_cmdlet", lambda s, c, p=None, **kw: trusts)
    result = mcp.tools["ad_list_trusts"]()
    assert result["data"] == trusts


# ---------------------------------------------------------------------------
# Writes
# ---------------------------------------------------------------------------

def test_ad_create_user_dry_run(write_mcp):
    result = write_mcp.tools["ad_create_user"](sam_account_name="jdoe", name="Jane Doe", dry_run=True)
    assert result["data"]["dry_run"] is True
    assert result["data"]["cmdlet"] == "New-ADUser"
    assert result["data"]["parameters"]["Enabled"] is False


def test_ad_set_user_enabled_picks_cmdlet(write_mcp):
    enabled = write_mcp.tools["ad_set_user_enabled"](identity="jdoe", enabled=True, dry_run=True)
    assert enabled["data"]["cmdlet"] == "Enable-ADAccount"

    disabled = write_mcp.tools["ad_set_user_enabled"](identity="jdoe", enabled=False, dry_run=True)
    assert disabled["data"]["cmdlet"] == "Disable-ADAccount"


def test_ad_unlock_user_dry_run(write_mcp):
    result = write_mcp.tools["ad_unlock_user"](identity="jdoe", dry_run=True)
    assert result["data"]["cmdlet"] == "Unlock-ADAccount"
    assert result["data"]["parameters"] == {"Identity": "jdoe"}


def test_ad_reset_user_password_dry_run_redacts_password(write_mcp):
    # The dry-run envelope goes straight to the MCP client; the plaintext new
    # password must never appear in it (the audit trail redacts separately).
    result = write_mcp.tools["ad_reset_user_password"](identity="jdoe", new_password="S3cr3t!", dry_run=True)
    assert result["data"]["dry_run"] is True
    assert result["data"]["script"] == "ad_reset_user_password"
    assert result["data"]["parameters"]["NewPassword"] == "***redacted***"
    assert "S3cr3t!" not in str(result)


def test_ad_reset_user_password_executes_via_script(write_mcp, monkeypatch):
    monkeypatch.setattr(
        ad_domain, "run_script",
        lambda server, name, params=None, **kw: {"reset": True, "identity": params["Identity"]},
    )
    result = write_mcp.tools["ad_reset_user_password"](identity="jdoe", new_password="S3cr3t!", dry_run=False)
    assert result["data"]["dry_run"] is False
    assert result["data"]["result"]["reset"] is True


def test_ad_add_group_member_dry_run(write_mcp):
    result = write_mcp.tools["ad_add_group_member"](group_identity="Admins", member_identity="jdoe", dry_run=True)
    assert result["data"]["cmdlet"] == "Add-ADGroupMember"
    assert result["data"]["parameters"]["Members"] == ["jdoe"]


def test_ad_remove_group_member_confirm_mismatch_blocked(write_mcp):
    result = write_mcp.tools["ad_remove_group_member"](
        group_identity="Admins", member_identity="jdoe", dry_run=False, confirm="wrong",
    )
    assert result["data"] is None
    assert result["errors"][0]["code"] == "Unsupported"


def test_ad_remove_group_member_confirm_match_executes(write_mcp, monkeypatch):
    from app.remoting import gate as gate_mod
    monkeypatch.setattr(gate_mod, "run_cmdlet", lambda server, cmdlet, params=None, **kw: {"removed": True})
    result = write_mcp.tools["ad_remove_group_member"](
        group_identity="Admins", member_identity="jdoe", dry_run=False, confirm="jdoe",
    )
    assert result["data"]["dry_run"] is False
    assert result["data"]["result"]["removed"] is True


def test_ad_delete_user_confirm_mismatch_blocked(write_mcp):
    result = write_mcp.tools["ad_delete_user"](identity="jdoe", dry_run=False, confirm="wrong")
    assert result["data"] is None
    assert result["errors"][0]["code"] == "Unsupported"


def test_ad_delete_user_confirm_match_executes(write_mcp, monkeypatch):
    from app.remoting import gate as gate_mod
    monkeypatch.setattr(gate_mod, "run_cmdlet", lambda server, cmdlet, params=None, **kw: {"deleted": True})
    result = write_mcp.tools["ad_delete_user"](identity="jdoe", dry_run=False, confirm="jdoe")
    assert result["data"]["dry_run"] is False
    assert result["data"]["result"]["deleted"] is True


def test_writes_invisible_when_gate_closed(domain_settings):
    domain_settings(AD_DEFAULT_SERVER="dc01")
    m = FakeMCP()
    ad_domain.register_ad_domain_write_tools(m)
    assert m.tools == {}


def test_ad_search_accepts_comma_separated_properties(mcp, monkeypatch):
    """Models emit `properties: cn,dNSHostName` bare; that used to fail validation."""
    seen = {}
    monkeypatch.setattr(ad_domain, "run_cmdlet",
                        lambda s, c, p: seen.update(p) or [])
    mcp.tools["ad_search"](ldap_filter="(objectClass=computer)",
                           properties="cn, dNSHostName")
    assert seen["Properties"] == ["cn", "dNSHostName"]


def test_ad_count_is_not_paginated(mcp, monkeypatch):
    """Regression: "how many users?" returned a different number each call because
    the model counted len(page). Counts are computed on the DC, never paginated."""
    fake = {"users": 4213, "usersEnabled": 3900, "usersDisabled": 313,
            "computers": 812, "computersEnabled": 800, "groups": 214,
            "searchBase": "(entire domain)"}
    monkeypatch.setattr(ad_domain, "run_script", lambda s, n, p: fake)
    r = mcp.tools["ad_count"]()
    assert r["data"]["users"] == 4213
    assert "truncated" in r and r["truncated"] is False


def test_ad_list_users_reports_total_not_just_page(mcp, monkeypatch):
    """The page is capped by MCP_MAX_RESULTS; total must expose the real size."""
    rows = [{"SamAccountName": f"u{i}"} for i in range(1200)]
    monkeypatch.setattr(ad_domain, "run_script", lambda s, n, p: rows)
    r = mcp.tools["ad_list_users"](limit=50)
    assert len(r["data"]) == 50
    assert r["total"] == 1200
    assert r["truncated"] is True


# ---------------------------------------------------------------------------
# ad_search empty-result hint: a wrong filter and "none exist" both return [],
# so a zero-row answer used to be reported as "there are none".
# ---------------------------------------------------------------------------

def test_ad_search_empty_result_hints_at_uac_bitmask(mcp, monkeypatch):
    monkeypatch.setattr(ad_domain, "run_cmdlet", lambda s, c, p: [])
    result = mcp.tools["ad_search"](ldap_filter="(&(objectClass=user)(userAccountControl=2))")
    assert result["total"] == 0
    assert "1.2.840.113556.1.4.803" in result["hint"]


def test_ad_search_no_hint_when_bitwise_rule_already_used(mcp, monkeypatch):
    monkeypatch.setattr(ad_domain, "run_cmdlet", lambda s, c, p: [])
    result = mcp.tools["ad_search"](
        ldap_filter="(userAccountControl:1.2.840.113556.1.4.803:=2)")
    assert "BITMASK" not in result["hint"]  # generic hint, not the bitmask lecture


def test_ad_search_empty_result_hints_at_nested_membership(mcp, monkeypatch):
    monkeypatch.setattr(ad_domain, "run_cmdlet", lambda s, c, p: [])
    result = mcp.tools["ad_search"](ldap_filter="(memberOf=CN=Admins,DC=corp,DC=local)")
    assert "1.2.840.113556.1.4.1941" in result["hint"]


def test_ad_search_no_hint_when_rows_returned(mcp, monkeypatch):
    monkeypatch.setattr(ad_domain, "run_cmdlet", lambda s, c, p: [{"Name": "jdoe"}])
    result = mcp.tools["ad_search"](ldap_filter="(userAccountControl=2)")
    assert "hint" not in result


def test_ad_replication_status_does_not_duplicate_failing_rows(mcp, monkeypatch):
    """`failing` used to repeat entire partner rows already present in `partners`;
    on an unhealthy domain every failing pair was serialised twice."""
    # raw Get-ADReplicationPartnerMetadata shape (PascalCase), as the DC returns it
    rows = [
        {"Partner": "dc2", "Partition": "DC=corp", "LastReplicationResult": 8524,
         "ConsecutiveReplicationFailures": 3, "LastReplicationSuccess": "2026-07-01T00:00:00Z"},
        {"Partner": "dc3", "Partition": "DC=corp", "LastReplicationResult": 0,
         "ConsecutiveReplicationFailures": 0, "LastReplicationSuccess": "2026-07-27T00:00:00Z"},
    ]
    monkeypatch.setattr(ad_domain, "list_domain_controllers", lambda server=None: ["dc1"])
    monkeypatch.setattr(ad_domain, "fan_out", lambda hosts, fn: ({"dc1": rows}, []))
    r = mcp.tools["ad_replication_status"]()
    assert r["data"]["failingCount"] == 1
    failing = r["data"]["failing"][0]
    assert failing["partner"] == "dc2"          # the one with failures
    # identifiers only — the full row stays in `partners`, not duplicated here
    assert "LastReplicationSuccess" not in failing


def test_ad_list_groups_enums_are_names_not_integers(mcp, monkeypatch):
    """GroupScope/GroupCategory serialised as bare ints ("GroupScope": 0), which a
    caller cannot interpret. Verified on the lab DC: now DomainLocal/Global/
    Universal and Security."""
    from app.remoting import executor
    body = executor._SCRIPTS["ad_list_groups"]
    assert "[string]$_.GroupScope" in body
    assert "[string]$_.GroupCategory" in body


def test_ad_list_groups_response_format_controls_distinguishedname(mcp, monkeypatch):
    """DistinguishedName was 2,490 B of an 8,993 B page of 50 groups and is only
    needed to act on a group. Measured: 9,970 B full -> 6,430 B concise (-35%)."""
    seen = {}

    def fake(server, name, params=None):
        seen.update(params or {})
        row = {"SamAccountName": "g", "Name": "g", "GroupScope": "Global",
               "GroupCategory": "Security"}
        if params.get("Full"):
            row["DistinguishedName"] = "CN=g,DC=corp,DC=local"
        return [row]

    monkeypatch.setattr(ad_domain, "run_script", fake)

    concise = mcp.tools["ad_list_groups"]()
    assert seen["Full"] is False
    assert "DistinguishedName" not in concise["data"][0]

    full = mcp.tools["ad_list_groups"](response_format="full")
    assert seen["Full"] is True
    assert full["data"][0]["DistinguishedName"] == "CN=g,DC=corp,DC=local"


def test_list_tools_response_format_makes_dn_opt_in(mcp, monkeypatch):
    """DistinguishedName is the largest per-row field in both list tools
    (measured 12-13% of the payload, ~59-64 B/row). SamAccountName still
    identifies the object for any follow-up lookup, so the DN is opt-in."""
    seen = {}

    def fake(server, name, params=None):
        seen[name] = params
        row = {"SamAccountName": "x", "Name": "x"}
        if params.get("Full"):
            row["DistinguishedName"] = "CN=x,DC=corp,DC=local"
        return [row]

    monkeypatch.setattr(ad_domain, "run_script", fake)

    for tool, script in (("ad_list_users", "ad_list_users"),
                         ("ad_list_computers", "ad_list_computers")):
        concise = mcp.tools[tool]()
        assert seen[script]["Full"] is False
        assert "DistinguishedName" not in concise["data"][0]

        full = mcp.tools[tool](response_format="full")
        assert seen[script]["Full"] is True
        assert full["data"][0]["DistinguishedName"] == "CN=x,DC=corp,DC=local"


def test_ad_get_group_uses_null_on_the_left():
    """`$x -ne $null` is a FILTER in PowerShell: for an empty group @() -ne $null
    returns @(), which is falsy, so recursiveCount came back null ("expansion
    failed") for a group that simply has no members -- destroying the
    unknown-vs-empty distinction the surrounding catch block exists to make."""
    from app.remoting import executor

    body = executor._SCRIPTS["ad_get_group"]
    assert "if ($null -ne $effective)" in body
    assert "if ($effective -ne $null)" not in body


def test_ad_get_user_memberof_is_always_a_list(mcp, monkeypatch):
    """MemberOf collapses to a bare string for a user in exactly one group
    (ConvertTo-Json single-element collapse, not prevented by @() on PS 5.1).
    The tool must coerce it so callers always get a list."""
    monkeypatch.setattr(ad_domain, "run_script",
                        lambda *a, **k: {"SamAccountName": "jdoe", "MemberOf": "CN=One,DC=x"})
    result = mcp.tools["ad_get_user"](identity="jdoe")
    assert result["data"]["MemberOf"] == ["CN=One,DC=x"]
