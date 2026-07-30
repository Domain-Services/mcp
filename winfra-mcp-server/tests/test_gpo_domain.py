"""Tests for GPO domain tools: read parsing, pagination, fan-out, and gated writes.

No live DC, no pypsrp: app.remoting.executor's run_cmdlet/run_script/fan_out
are monkeypatched as imported into app.tools.gpo_domain.
"""

import pytest

from app import config
from app.remoting import ErrorCode, RemotingError
from app.remoting.executor import _SCRIPTS
from app.tools import gpo_domain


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
        monkeypatch.setenv("AD_DEFAULT_SERVER", "dc01")
        for k, v in env.items():
            monkeypatch.setenv(k, v)
        new = config.Settings.from_env()
        monkeypatch.setattr(config, "settings", new)
        return new
    return make


@pytest.fixture
def mcp(domain_settings):
    domain_settings()
    m = FakeMCP()
    gpo_domain.register_gpo_domain_tools(m)
    return m


# ---------------------------------------------------------------------------
# Fake GPO fixtures
# ---------------------------------------------------------------------------

FAKE_GPO = {
    "DisplayName": "Default Domain Policy",
    "Id": "31b2f340-016d-11d2-945f-00c04fb984f9",
    "Owner": "DOMAIN\\Domain Admins",
    "CreationTime": "2020-01-01T00:00:00",
    "ModificationTime": "2024-01-01T00:00:00",
    "GpoStatus": "AllSettingsEnabled",
    "WmiFilter": None,
    "User": {"Enabled": True, "DSVersion": 5, "SysvolVersion": 5},
    "Computer": {"Enabled": True, "DSVersion": 3, "SysvolVersion": 3},
}


# ---------------------------------------------------------------------------
# gpo_list
# ---------------------------------------------------------------------------

def test_gpo_list_parses_fake_cmdlet_json(mcp, monkeypatch):
    monkeypatch.setattr(gpo_domain, "run_cmdlet", lambda server, cmdlet, params: [FAKE_GPO])
    result = mcp.tools["gpo_list"]()
    assert result["errors"] == []
    assert result["data"][0]["name"] == "Default Domain Policy"
    assert result["data"][0]["guid"] == "31b2f340-016d-11d2-945f-00c04fb984f9"
    assert result["data"][0]["userAdVersion"] == 5
    assert result["data"][0]["computerSysvolVersion"] == 3


def test_gpo_list_single_object_collapse(mcp, monkeypatch):
    # ConvertTo-Json collapses a single item to a dict, not a list.
    monkeypatch.setattr(gpo_domain, "run_cmdlet", lambda server, cmdlet, params: FAKE_GPO)
    result = mcp.tools["gpo_list"]()
    assert len(result["data"]) == 1


def test_gpo_list_pagination_truncates(mcp, monkeypatch):
    many = [{**FAKE_GPO, "Id": f"guid-{i}", "DisplayName": f"GPO{i}"} for i in range(10)]
    monkeypatch.setattr(gpo_domain, "run_cmdlet", lambda server, cmdlet, params: many)
    result = mcp.tools["gpo_list"](limit=3, offset=2)
    assert len(result["data"]) == 3
    assert result["data"][0]["name"] == "GPO2"
    assert result["truncated"] is True


# ---------------------------------------------------------------------------
# gpo_get
# ---------------------------------------------------------------------------

def test_gpo_get_parses_report(mcp, monkeypatch):
    fake_report = {
        "name": "Default Domain Policy",
        "guid": "31b2f340-016d-11d2-945f-00c04fb984f9",
        "extensions": [{"scope": "Computer", "name": "Security", "settings": [{"name": "MinPwdLen", "value": "8"}]}],
    }
    monkeypatch.setattr(gpo_domain, "run_script", lambda server, name, params=None: fake_report)
    result = mcp.tools["gpo_get"](guid="31b2f340-016d-11d2-945f-00c04fb984f9")
    assert result["data"]["name"] == "Default Domain Policy"
    assert result["data"]["extensions"][0]["settings"][0]["value"] == "8"


# ---------------------------------------------------------------------------
# gpo_links
# ---------------------------------------------------------------------------

def test_gpo_links_by_gpo(mcp, monkeypatch):
    calls = []

    def fake_run_script(server, name, params=None):
        calls.append((name, params))
        return [{"target": "OU=Sales,DC=corp,DC=local", "order": 1, "linkEnabled": True, "enforced": False}]

    monkeypatch.setattr(gpo_domain, "run_script", fake_run_script)
    result = mcp.tools["gpo_links"](gpo_guid="31b2f340-016d-11d2-945f-00c04fb984f9")
    assert calls[0][0] == "gpo_links_by_gpo"
    assert result["data"][0]["target"] == "OU=Sales,DC=corp,DC=local"


def test_gpo_links_by_target(mcp, monkeypatch):
    calls = []

    def fake_run_script(server, name, params=None):
        calls.append((name, params))
        return {"target": "OU=Sales,DC=corp,DC=local", "inheritanceBlocked": True, "links": []}

    monkeypatch.setattr(gpo_domain, "run_script", fake_run_script)
    result = mcp.tools["gpo_links"](target="OU=Sales,DC=corp,DC=local")
    assert calls[0][0] == "gpo_links_by_target"
    assert result["data"]["inheritanceBlocked"] is True


def test_gpo_links_requires_one_arg(mcp):
    result = mcp.tools["gpo_links"]()
    assert result["data"] is None
    assert result["errors"][0]["code"] == "Unsupported"


def test_gpo_links_by_gpo_and_unlinked_scan_include_sites():
    # Site-linked GPOs must be reachable, not just domain-NC gPLink targets.
    for script_name in ("gpo_links_by_gpo", "gpo_unlinked_scan"):
        body = _SCRIPTS[script_name]
        assert "CN=Sites" in body
        assert "configurationNamingContext" in body


# ---------------------------------------------------------------------------
# gpo_unlinked
# ---------------------------------------------------------------------------

def test_gpo_unlinked_parses_scan(mcp, monkeypatch):
    fake = {"unlinkedGpos": [{"name": "Orphan GPO", "guid": "abc"}], "orphanSysvolFolders": ["{deadbeef}"]}
    monkeypatch.setattr(gpo_domain, "run_script", lambda server, name, params=None: fake)
    result = mcp.tools["gpo_unlinked"]()
    assert result["data"]["unlinkedGpos"][0]["name"] == "Orphan GPO"
    assert result["data"]["orphanSysvolFolders"] == ["{deadbeef}"]


# ---------------------------------------------------------------------------
# gpo_wmifilter_list
# ---------------------------------------------------------------------------

def test_gpo_wmifilter_list_parses_scan(mcp, monkeypatch):
    fake = [
        {"name": "Laptops", "guid": "{abc}", "query": "SELECT * FROM Win32_Battery", "author": "DOMAIN\\admin", "unused": False},
        {"name": "Old Filter", "guid": "{dead}", "query": "SELECT * FROM Win32_OperatingSystem", "author": "DOMAIN\\admin", "unused": True},
    ]
    monkeypatch.setattr(gpo_domain, "run_script", lambda server, name, params=None: fake)
    result = mcp.tools["gpo_wmifilter_list"]()
    assert result["data"][0]["name"] == "Laptops"
    assert result["data"][1]["unused"] is True


def test_gpo_wmifilter_scan_script_scopes_wmi_policy_container():
    body = _SCRIPTS["gpo_wmifilter_scan"]
    assert "CN=WMIPolicy" in body
    assert "msWMI-Som" in body


# ---------------------------------------------------------------------------
# gpo_starter_list
# ---------------------------------------------------------------------------

def test_gpo_starter_list_parses(mcp, monkeypatch):
    fake = [{"DisplayName": "Windows 10 Baseline", "Id": "guid-1", "Description": "Baseline starter"}]
    monkeypatch.setattr(gpo_domain, "run_cmdlet", lambda server, cmdlet, params: fake)
    result = mcp.tools["gpo_starter_list"]()
    assert result["data"][0]["name"] == "Windows 10 Baseline"
    assert result["data"][0]["guid"] == "guid-1"
    assert result["data"][0]["comment"] == "Baseline starter"


def test_gpo_starter_list_passes_all_switch(mcp, monkeypatch):
    """Get-GPStarterGPO can't resolve its parameter set without -All."""
    seen = {}
    def fake(server, cmdlet, params):
        seen.update(params)
        return []
    monkeypatch.setattr(gpo_domain, "run_cmdlet", fake)
    mcp.tools["gpo_starter_list"]()
    assert seen == {"All": True}


def test_gpo_starter_list_empty_store_is_not_a_hard_error(mcp, monkeypatch):
    """Observed on a live DC with no Starter GPO ever created: the cmdlet fails
    with a bare 'The system cannot find the path specified. (0x80070003)'."""
    def boom(server, cmdlet, params):
        raise gpo_domain.RemotingError(
            gpo_domain.ErrorCode.NOT_FOUND,
            "The system cannot find the path specified. (Exception from HRESULT: 0x80070003)",
        )
    monkeypatch.setattr(gpo_domain, "run_cmdlet", boom)
    result = mcp.tools["gpo_starter_list"]()
    assert result["data"] == []
    assert "has ever been created" in result["errors"][0]["message"]


# ---------------------------------------------------------------------------
# gpo_permissions
# ---------------------------------------------------------------------------

def test_gpo_permissions_parses(mcp, monkeypatch):
    fake = {"Trustee": {"Name": "DOMAIN\\Authenticated Users"}, "Permission": "GpoApply"}
    monkeypatch.setattr(gpo_domain, "run_cmdlet", lambda server, cmdlet, params: fake)
    result = mcp.tools["gpo_permissions"](guid="abc")
    assert result["data"][0]["Permission"] == "GpoApply"


# ---------------------------------------------------------------------------
# gpo_search
# ---------------------------------------------------------------------------

def test_gpo_search_pagination(mcp, monkeypatch):
    matches = [{"gpoName": f"GPO{i}", "gpoGuid": str(i), "setting": "X", "snippet": "y"} for i in range(5)]
    monkeypatch.setattr(gpo_domain, "run_script", lambda server, name, params=None: matches)
    result = mcp.tools["gpo_search"](query="X", limit=2)
    assert len(result["data"]) == 2
    assert result["truncated"] is True


def test_gpo_search_surfaces_failed_report_as_error_not_missing_setting(mcp, monkeypatch):
    """A GPO whose report fails to generate must not silently read as 'setting
    not found' -- the old script just `continue`d past it. The failure has to
    land in errors[], not be dropped as if the GPO simply didn't have the
    setting."""
    rows = [
        {"gpoName": "Good GPO", "gpoGuid": "g1", "setting": "Foo", "snippet": "bar"},
        {"gpoName": "Broken GPO", "gpoGuid": "g2", "error": "Get-GPOReport : Access is denied."},
    ]
    monkeypatch.setattr(gpo_domain, "run_script", lambda server, name, params=None: rows)
    result = mcp.tools["gpo_search"](query="Foo")
    assert len(result["data"]) == 1
    assert result["data"][0]["gpoName"] == "Good GPO"
    assert result["errors"][0]["gpo"] == "Broken GPO"
    assert result["errors"][0]["message"] == "Get-GPOReport : Access is denied."


# ---------------------------------------------------------------------------
# gpo_diff
# ---------------------------------------------------------------------------

def test_gpo_diff_structural(mcp, monkeypatch):
    reports = {
        "GpoA": {"name": "A", "extensions": [{"name": "Security", "settings": [{"name": "X", "value": "1"}]}]},
        "GpoB": {"name": "B", "extensions": [{"name": "Security", "settings": [{"name": "X", "value": "2"}]}]},
    }

    def fake_run_script(server, name, params=None):
        return reports["GpoA"] if params.get("Name") == "GpoA" else reports["GpoB"]

    monkeypatch.setattr(gpo_domain, "run_script", fake_run_script)
    result = mcp.tools["gpo_diff"](gpo_a="GpoA", gpo_b="GpoB")
    assert result["data"]["identical"] is False
    changed_paths = {c["path"] for c in result["data"]["changed"]}
    assert "name" in changed_paths


def test_gpo_diff_identical(mcp, monkeypatch):
    same = {"name": "A", "extensions": []}
    monkeypatch.setattr(gpo_domain, "run_script", lambda server, name, params=None: same)
    result = mcp.tools["gpo_diff"](gpo_a="GpoA")
    assert result["data"]["identical"] is True


def test_gpo_diff_missing_gpo_is_a_structured_notfound(mcp, monkeypatch):
    """Same underlying script as gpo_get (gpo_report_json throws 'GPO not
    found: ...' for a missing GPO), but gpo_diff let that RemotingError raise
    out of the tool as a hard crash instead of the graceful NotFound envelope
    gpo_get already returns for the identical failure."""
    def boom(server, name, params=None):
        raise RemotingError(ErrorCode.NOT_FOUND,
                            'The "No Such GPO" GPO was not found in the ds.team domain.')
    monkeypatch.setattr(gpo_domain, "run_script", boom)
    result = mcp.tools["gpo_diff"](gpo_a="No Such GPO", gpo_b="Also Missing")
    assert result["data"] is None
    assert result["errors"][0]["code"] == "NotFound"


# ---------------------------------------------------------------------------
# gpo_version_drift / fan-out partial failure
# ---------------------------------------------------------------------------

def test_gpo_version_drift_partial_failure(mcp, monkeypatch):
    monkeypatch.setattr(gpo_domain, "list_domain_controllers", lambda: ["dc01", "dc02", "dc03"])

    def fake_list_gpos(server):
        if server == "dc02":
            raise RemotingError(ErrorCode.TIMEOUT, "timed out", server)
        version = 5 if server == "dc01" else 4  # dc03 drifted
        return [
            {
                "name": "Default Domain Policy",
                "guid": "g1",
                "owner": None,
                "created": None,
                "modified": None,
                "gpoStatus": None,
                "wmiFilter": None,
                "userEnabled": True,
                "userAdVersion": version,
                "userSysvolVersion": version,
                "computerEnabled": True,
                "computerAdVersion": version,
                "computerSysvolVersion": version,
            }
        ]

    monkeypatch.setattr(gpo_domain, "_list_gpos", fake_list_gpos)
    result = mcp.tools["gpo_version_drift"]()
    assert len(result["errors"]) == 1
    assert result["errors"][0]["server"] == "dc02"
    assert result["data"]["g1"]["drifted"] is True
    assert set(result["data"]["g1"]["perDc"]) == {"dc01", "dc03"}


def test_gpo_version_drift_flags_gpo_missing_from_a_queried_dc(mcp, monkeypatch):
    # dc02 answers successfully but simply doesn't have the GPO at all.
    monkeypatch.setattr(gpo_domain, "list_domain_controllers", lambda: ["dc01", "dc02"])

    def fake_list_gpos(server):
        if server == "dc02":
            return []
        return [
            {
                "name": "Default Domain Policy", "guid": "g1", "owner": None, "created": None,
                "modified": None, "gpoStatus": None, "wmiFilter": None, "userEnabled": True,
                "userAdVersion": 5, "userSysvolVersion": 5, "computerEnabled": True,
                "computerAdVersion": 5, "computerSysvolVersion": 5,
            }
        ]

    monkeypatch.setattr(gpo_domain, "_list_gpos", fake_list_gpos)
    result = mcp.tools["gpo_version_drift"]()
    assert result["data"]["g1"]["drifted"] is True
    assert result["data"]["g1"]["missingOn"] == ["dc02"]


# ---------------------------------------------------------------------------
# gpo_inventory
# ---------------------------------------------------------------------------

def test_gpo_inventory_summary(mcp, monkeypatch):
    monkeypatch.setattr(gpo_domain, "_list_gpos", lambda server: [
        {
            "name": "Default Domain Policy", "guid": "g1", "owner": None, "created": None,
            "modified": None, "gpoStatus": None, "wmiFilter": None, "userEnabled": True,
            "userAdVersion": 1, "userSysvolVersion": 1, "computerEnabled": True,
            "computerAdVersion": 1, "computerSysvolVersion": 1,
        }
    ])
    monkeypatch.setattr(gpo_domain, "list_domain_controllers", lambda: ["dc01"])
    fake_unlinked = {"unlinkedGpos": [{"name": "Orphan", "guid": "g2"}], "orphanSysvolFolders": []}
    monkeypatch.setattr(gpo_domain, "run_script", lambda server, name, params=None: fake_unlinked)
    result = mcp.tools["gpo_inventory"]()
    summary = result["data"]["summary"]
    assert summary["totalGpos"] == 1
    assert summary["unlinkedCount"] == 1
    assert summary["versionDriftCount"] == 0
    assert summary["dcsQueried"] == 1


# ---------------------------------------------------------------------------
# gpo_rsop
# ---------------------------------------------------------------------------

def test_gpo_rsop_flags_limitation_in_docstring(mcp):
    assert "not reliably runnable over PSRP" in mcp.tools["gpo_rsop"].__doc__


def test_gpo_rsop_parses(mcp, monkeypatch):
    fake = {"computer": "WKS01", "user": None, "appliedComputerGpos": ["Default Domain Policy"], "appliedUserGpos": []}
    monkeypatch.setattr(gpo_domain, "run_script", lambda server, name, params=None: fake)
    result = mcp.tools["gpo_rsop"](computer="WKS01")
    assert result["data"]["appliedComputerGpos"] == ["Default Domain Policy"]


# ---------------------------------------------------------------------------
# Write tools: gate closed by default
# ---------------------------------------------------------------------------

def test_write_tools_not_registered_by_default(domain_settings):
    domain_settings()
    m = FakeMCP()
    gpo_domain.register_gpo_domain_write_tools(m)
    assert m.tools == {}


# ---------------------------------------------------------------------------
# Write tools: gate open (MCP_ENABLE_WRITES + MCP_ENABLE_WRITES_GPO)
# ---------------------------------------------------------------------------

@pytest.fixture
def write_mcp(domain_settings):
    domain_settings(MCP_ENABLE_WRITES="true", MCP_ENABLE_WRITES_GPO="true")
    m = FakeMCP()
    gpo_domain.register_gpo_domain_write_tools(m)
    return m


def test_gpo_create_dry_run_returns_planned_cmdlet(write_mcp):
    result = write_mcp.tools["gpo_create"](name="New GPO", dry_run=True)
    assert result["data"]["dry_run"] is True
    assert result["data"]["cmdlet"] == "New-GPO"
    assert result["data"]["parameters"] == {"Name": "New GPO"}


def test_gpo_link_dry_run_returns_planned_cmdlet(write_mcp):
    result = write_mcp.tools["gpo_link"](guid="g1", target="OU=Sales,DC=corp,DC=local", enforced=True, dry_run=True)
    assert result["data"]["cmdlet"] == "New-GPLink"
    assert result["data"]["parameters"]["Enforced"] == "Yes"


def test_gpo_set_status_dry_run(write_mcp):
    result = write_mcp.tools["gpo_set_status"](guid="g1", status="AllSettingsDisabled", dry_run=True)
    assert result["data"]["dry_run"] is True
    assert result["data"]["script"] == "gpo_set_status"
    assert result["data"]["parameters"] == {"Guid": "g1", "Status": "AllSettingsDisabled"}


def test_gpo_set_status_executes(write_mcp, monkeypatch):
    fake_result = {"guid": "g1", "gpoStatus": "AllSettingsDisabled"}
    monkeypatch.setattr(gpo_domain, "run_script", lambda server, name, params=None: fake_result)
    result = write_mcp.tools["gpo_set_status"](guid="g1", status="AllSettingsDisabled", dry_run=False)
    assert result["data"]["dry_run"] is False
    assert result["data"]["result"]["gpoStatus"] == "AllSettingsDisabled"


def test_gpo_unlink_destructive_confirm_mismatch_blocked(write_mcp):
    result = write_mcp.tools["gpo_unlink"](
        guid="g1", target="OU=Sales,DC=corp,DC=local", dry_run=False, confirm="wrong-target"
    )
    assert result["data"] is None
    assert result["errors"][0]["code"] == "Unsupported"


def test_gpo_unlink_destructive_confirm_match_executes(write_mcp, monkeypatch):
    # plan_or_run's non-dry-run path calls run_cmdlet from within app.remoting.gate.
    from app.remoting import gate as gate_mod

    monkeypatch.setattr(gate_mod, "run_cmdlet", lambda server, cmdlet, params, json_depth=4: {"ok": True})
    target = "OU=Sales,DC=corp,DC=local"
    result = write_mcp.tools["gpo_unlink"](guid="g1", target=target, dry_run=False, confirm=target)
    assert result["data"]["dry_run"] is False


def test_gpo_delete_destructive_confirm_mismatch_blocked(write_mcp):
    result = write_mcp.tools["gpo_delete"](guid="g1", dry_run=False, confirm="g2")
    assert result["data"] is None
    assert result["errors"][0]["code"] == "Unsupported"


def test_gpo_restore_destructive_confirm_mismatch_blocked(write_mcp):
    result = write_mcp.tools["gpo_restore"](guid="g1", backup_dir="C:\\backups", dry_run=False, confirm="g2")
    assert result["data"] is None
    assert result["errors"][0]["code"] == "Unsupported"


def test_gpo_backup_dry_run(write_mcp):
    result = write_mcp.tools["gpo_backup"](guid="g1", backup_dir="C:\\backups", dry_run=True)
    assert result["data"]["cmdlet"] == "Backup-GPO"
    assert result["data"]["parameters"] == {"Guid": "g1", "Path": "C:\\backups"}


def test_gpo_import_dry_run(write_mcp):
    result = write_mcp.tools["gpo_import"](guid="g1", backup_dir="C:\\backups", backup_id="b1", dry_run=True)
    assert result["data"]["cmdlet"] == "Import-GPO"
    assert result["data"]["parameters"]["TargetGuid"] == "g1"
    assert result["data"]["parameters"]["BackupId"] == "b1"


def test_gpo_import_requires_backup_id(write_mcp):
    with pytest.raises(ValueError):
        write_mcp.tools["gpo_import"](guid="g1", backup_dir="C:\\backups", dry_run=True)


def test_gpo_set_permissions_dry_run(write_mcp):
    result = write_mcp.tools["gpo_set_permissions"](
        guid="g1", trustee="DOMAIN\\Some Group", permission_level="GpoApply", dry_run=True
    )
    assert result["data"]["cmdlet"] == "Set-GPPermission"
    assert result["data"]["parameters"]["PermissionLevel"] == "GpoApply"


def test_gpo_set_link_order_dry_run(write_mcp):
    result = write_mcp.tools["gpo_set_link_order"](guid="g1", target="OU=Sales,DC=corp,DC=local", order=2, dry_run=True)
    assert result["data"]["parameters"]["Order"] == 2


def test_gpo_rename_dry_run(write_mcp):
    result = write_mcp.tools["gpo_rename"](guid="g1", new_name="Renamed", dry_run=True)
    assert result["data"]["cmdlet"] == "Rename-GPO"
    assert result["data"]["parameters"]["TargetName"] == "Renamed"


def test_gpo_set_registry_setting_dry_run(write_mcp):
    result = write_mcp.tools["gpo_set_registry_setting"](
        guid="g1", key="HKLM\\Software\\Test", value_name="Val", value="1", value_type="DWord", dry_run=True
    )
    assert result["data"]["cmdlet"] == "Set-GPRegistryValue"
    assert result["data"]["parameters"]["Type"] == "DWord"


def test_gpo_set_enforced_dry_run(write_mcp):
    result = write_mcp.tools["gpo_set_enforced"](
        guid="g1", target="OU=Sales,DC=corp,DC=local", enforced=False, dry_run=True
    )
    assert result["data"]["parameters"]["Enforced"] == "No"


# ---------------------------------------------------------------------------
# Gate closed for a different namespace still hides gpo writes
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# _gpo_findings (pure analyzer, no I/O, no DC)
# ---------------------------------------------------------------------------

def _base_row(**over):
    row = {
        "guid": "g1", "name": "GPO A", "createdTime": None, "modifiedTime": None,
        "computerEnabled": True, "userEnabled": True,
        "computerSettingsCount": 1, "userSettingsCount": 1,
        "registrySettings": [], "wmiFilterId": None, "wmiFilterName": None,
        "permissions": [{"trustee": "Authenticated Users", "permission": "GpoApply"}],
        "linkCount": 1, "linksEnabled": [True],
    }
    row.update(over)
    return row


def test_findings_conflicting_setting_detected():
    rows = [
        _base_row(guid="g1", name="GPO A", registrySettings=[
            {"scope": "Computer", "key": "HKLM\\Software\\X", "valueName": "V", "value": "1"}
        ]),
        _base_row(guid="g2", name="GPO B", registrySettings=[
            {"scope": "Computer", "key": "HKLM\\Software\\X", "valueName": "V", "value": "2"}
        ]),
    ]
    findings = gpo_domain._gpo_findings(rows)
    conflicts = [f for f in findings if f["kind"] == "conflicting-setting"]
    assert len(conflicts) == 1
    assert conflicts[0]["severity"] == "high"
    assert set(conflicts[0]["others"]) == {"GPO A", "GPO B"}


def test_findings_same_value_is_not_a_conflict():
    rows = [
        _base_row(guid="g1", name="GPO A", registrySettings=[
            {"scope": "Computer", "key": "HKLM\\Software\\X", "valueName": "V", "value": "1"}
        ]),
        _base_row(guid="g2", name="GPO B", registrySettings=[
            {"scope": "Computer", "key": "HKLM\\Software\\X", "valueName": "V", "value": "1"}
        ]),
    ]
    findings = gpo_domain._gpo_findings(rows)
    assert not any(f["kind"] == "conflicting-setting" for f in findings)


def test_findings_empty_gpo():
    rows = [_base_row(computerSettingsCount=0, userSettingsCount=0)]
    findings = gpo_domain._gpo_findings(rows)
    assert any(f["kind"] == "empty-gpo" and f["severity"] == "medium" for f in findings)


def test_findings_half_disabled_with_settings():
    rows = [_base_row(userEnabled=False, userSettingsCount=3)]
    findings = gpo_domain._gpo_findings(rows)
    assert any(f["kind"] == "half-disabled-with-settings" and f["severity"] == "high" for f in findings)


def test_findings_unlinked():
    rows = [_base_row(linkCount=0, linksEnabled=[])]
    findings = gpo_domain._gpo_findings(rows)
    assert any(f["kind"] == "unlinked" and f["severity"] == "medium" for f in findings)


def test_findings_all_links_disabled():
    rows = [_base_row(linkCount=2, linksEnabled=[False, False])]
    findings = gpo_domain._gpo_findings(rows)
    assert any(f["kind"] == "all-links-disabled" and f["severity"] == "medium" for f in findings)


def test_findings_no_apply_permission():
    rows = [_base_row(permissions=[{"trustee": "Some User", "permission": "GpoRead"}])]
    findings = gpo_domain._gpo_findings(rows)
    assert any(f["kind"] == "no-apply-permission" and f["severity"] == "high" for f in findings)


def test_findings_unknown_permissions_emits_nothing():
    rows = [_base_row(permissions=[])]
    findings = gpo_domain._gpo_findings(rows)
    assert not any(f["kind"] == "no-apply-permission" for f in findings)


def test_findings_missing_wmi_filter():
    rows = [_base_row(wmiFilterId="{abc}", wmiFilterName=None)]
    findings = gpo_domain._gpo_findings(rows)
    assert any(f["kind"] == "missing-wmi-filter" and f["severity"] == "medium" for f in findings)


def test_findings_error_rows_are_skipped():
    rows = [{"guid": "g1", "name": "Broken", "error": "boom"}]
    findings = gpo_domain._gpo_findings(rows)
    assert findings == []


def test_findings_severity_ordering():
    rows = [
        _base_row(guid="g1", name="Z GPO", linkCount=0, linksEnabled=[]),  # medium
        _base_row(guid="g2", name="A GPO", userEnabled=False, userSettingsCount=2),  # high
        _base_row(guid="g3", name="M GPO", linkCount=0, linksEnabled=[]),  # medium
    ]
    findings = gpo_domain._gpo_findings(rows)
    severities = [f["severity"] for f in findings]
    assert severities == sorted(severities, key=lambda s: gpo_domain._SEVERITY_ORDER[s])
    # within same severity, sorted by GPO name
    medium_names = [f["gpo"] for f in findings if f["severity"] == "medium"]
    assert medium_names == sorted(medium_names)


# ---------------------------------------------------------------------------
# gpo_analyze tool
# ---------------------------------------------------------------------------

def test_gpo_analyze_maps_scan_to_envelope(mcp, monkeypatch):
    fake_rows = [
        _base_row(guid="g1", name="GPO A", linkCount=0, linksEnabled=[]),
        {"guid": "g2", "name": "Broken GPO", "error": "report unreadable"},
    ]
    monkeypatch.setattr(gpo_domain, "run_script", lambda server, name, params=None: fake_rows)
    result = mcp.tools["gpo_analyze"]()
    assert result["errors"][0]["gpo"] == "Broken GPO"
    assert result["data"]["summary"]["gposScanned"] == 1
    assert result["data"]["summary"]["medium"] == 1
    assert result["data"]["summary"]["high"] == 0
    assert result["data"]["findings"][0]["kind"] == "unlinked"


def test_gpo_writes_hidden_when_only_other_namespace_open(domain_settings):
    domain_settings(MCP_ENABLE_WRITES="true", MCP_ENABLE_WRITES_DNS="true")
    m = FakeMCP()
    gpo_domain.register_gpo_domain_write_tools(m)
    assert m.tools == {}


def _row(**kw):
    base = {"guid": "g", "name": "G", "computerEnabled": True, "userEnabled": True,
            "computerSettingsCount": 1, "userSettingsCount": 1, "linkCount": 1,
            "linksEnabled": [True], "registrySettings": [],
            "permissions": [{"trustee": "Authenticated Users", "permission": "GpoApply"}]}
    base.update(kw)
    return base


def test_enabled_empty_half_is_an_optimization_finding():
    kinds = {f["kind"] for f in gpo_domain._gpo_findings([_row(userSettingsCount=0)])}
    assert "enabled-empty-half" in kinds
    # a populated enabled half must not be flagged
    assert "enabled-empty-half" not in {
        f["kind"] for f in gpo_domain._gpo_findings([_row()])}


def test_unlinked_gpo_is_not_reported_as_all_links_disabled():
    """Live regression: an absent <LinksTo> yielded one all-null entry, so an
    unlinked GPO was reported as 'all 1 link(s) disabled'."""
    kinds = {f["kind"] for f in gpo_domain._gpo_findings([_row(linkCount=0, linksEnabled=[])])}
    assert "unlinked" in kinds
    assert "all-links-disabled" not in kinds


def test_admx_policy_state_conflict_is_detected():
    """Real GPOs carry ADMX Policy name+state, not raw registry values."""
    rows = [
        _row(guid="a", name="A", registrySettings=[
            {"scope": "Computer", "key": "Policy", "valueName": "Prevent installation of removable devices", "value": "Enabled"}]),
        _row(guid="b", name="B", registrySettings=[
            {"scope": "Computer", "key": "Policy", "valueName": "Prevent installation of removable devices", "value": "Disabled"}]),
    ]
    conflicts = [f for f in gpo_domain._gpo_findings(rows) if f["kind"] == "conflicting-setting"]
    assert len(conflicts) == 1
    assert set(conflicts[0]["others"]) == {"A", "B"}


def test_findings_conflict_on_admx_policy_rows():
    """The shape real GPOs actually produce: ADMX Policy name + Enabled/Disabled state.

    Extraction of these rows was dead until the report XML's q1: namespace
    prefix was handled, so this comparison had never run on a real report.
    """
    rows = [
        _base_row(guid="g1", name="Baseline", registrySettings=[
            {"scope": "Computer", "key": "Policy",
             "valueName": "Turn off Windows Defender Antivirus", "value": "Enabled"}
        ]),
        _base_row(guid="g2", name="Security Hardening", registrySettings=[
            {"scope": "Computer", "key": "Policy",
             "valueName": "Turn off Windows Defender Antivirus", "value": "Disabled"}
        ]),
    ]
    conflicts = [f for f in gpo_domain._gpo_findings(rows) if f["kind"] == "conflicting-setting"]
    assert len(conflicts) == 1
    assert set(conflicts[0]["others"]) == {"Baseline", "Security Hardening"}
    assert "Baseline=Enabled" in conflicts[0]["detail"]
    assert "Security Hardening=Disabled" in conflicts[0]["detail"]


def test_findings_same_gpo_listing_a_setting_twice_is_not_a_conflict():
    """One GPO is not in conflict with itself; the scan can list a setting twice."""
    rows = [
        _base_row(guid="g1", name="GPO A", registrySettings=[
            {"scope": "Computer", "key": "HKLM\\Software\\X", "valueName": "V", "value": "1"},
            {"scope": "Computer", "key": "HKLM\\Software\\X", "valueName": "V", "value": "2"},
        ]),
    ]
    assert not any(f["kind"] == "conflicting-setting" for f in gpo_domain._gpo_findings(rows))


def test_findings_conflict_scoped_per_half():
    """Same policy name in the Computer half and the User half is not a conflict."""
    rows = [
        _base_row(guid="g1", name="GPO A", registrySettings=[
            {"scope": "Computer", "key": "Policy", "valueName": "Turn off Autoplay", "value": "Enabled"}
        ]),
        _base_row(guid="g2", name="GPO B", registrySettings=[
            {"scope": "User", "key": "Policy", "valueName": "Turn off Autoplay", "value": "Disabled"}
        ]),
    ]
    assert not any(f["kind"] == "conflicting-setting" for f in gpo_domain._gpo_findings(rows))


def test_findings_conflict_across_three_gpos_lists_all():
    rows = [
        _base_row(guid=g, name=n, registrySettings=[
            {"scope": "Computer", "key": "Policy", "valueName": "Password Length", "value": v}
        ])
        for g, n, v in (("g1", "A", "8"), ("g2", "B", "14"), ("g3", "C", "8"))
    ]
    conflicts = [f for f in gpo_domain._gpo_findings(rows) if f["kind"] == "conflicting-setting"]
    assert len(conflicts) == 1
    assert set(conflicts[0]["others"]) == {"A", "B", "C"}


def test_gpo_analyze_scan_reads_permissions_from_the_report_xml():
    """Permissions now come from the report XML already fetched, not a SECOND
    Get-GPPermission call per GPO. The XML spells the apply right "Apply Group
    Policy"; it must be normalised to the GpoApply token the analyzer expects,
    or every GPO would be falsely flagged no-apply-permission."""
    from app.remoting import executor
    body = executor._SCRIPTS["gpo_analyze_scan"]
    assert "Get-GPPermission -Guid" not in body   # not INVOKED (the comment mentions it)
    assert "SecurityDescriptor.Permissions.TrusteePermissions" in body
    assert "'GpoApply'" in body and "Apply Group Policy" in body


def test_gpo_get_missing_gpo_is_a_structured_notfound(monkeypatch):
    """Verified live: Get-GPOReport fails non-terminating for a GPO that does
    not exist, so [xml]$null produced an all-null skeleton and gpo_get returned
    a complete-looking GPO object -- an agent would conclude it exists."""
    from app.remoting import ErrorCode, RemotingError
    from app.tools import gpo_domain

    captured = {}

    class CapturingMcp:
        def tool(self):
            def deco(fn):
                captured[fn.__name__] = fn
                return fn
            return deco

    gpo_domain.register_gpo_domain_tools(CapturingMcp())

    def boom(*a, **k):
        raise RemotingError(ErrorCode.NOT_FOUND,
                            'The "No Such GPO" GPO was not found in the ds.team domain.')
    monkeypatch.setattr(gpo_domain, "run_script", boom)
    result = captured["gpo_get"](name="No Such GPO")
    assert result["data"] is None
    assert result["errors"][0]["code"] == "NotFound"


def test_gpo_report_script_filters_phantom_links():
    """An unlinked GPO has no LinksTo element; piping $null through
    ForEach-Object still emits one all-null object, so gpo_get reported the
    unlinked 'Dev Baseline' as having one link -- contradicting gpo_unlinked.
    The Where-Object guard is what prevents that."""
    from app.remoting import executor

    body = executor._SCRIPTS["gpo_report_json"]
    assert "$gpo.LinksTo | Where-Object { $_.SOMPath }" in body
    assert "throw \"GPO not found" in body


def test_dns_and_dfs_notfound_phrasings_classify(monkeypatch):
    """Both phrasings were observed live and both fell through to the generic
    RemotingFailure bucket."""
    from app.remoting.errors import ErrorCode, classify_ps_error

    assert classify_ps_error(
        "The zone no-such-zone.zzz was not found on server LAB-DC1.").code == ErrorCode.NOT_FOUND
    assert classify_ps_error(
        "The requested object could not be found.").code == ErrorCode.NOT_FOUND
    # DHCP's wording stays generic on purpose: it cannot distinguish a missing
    # scope from an access failure, and NotFound would be a false claim.
    assert classify_ps_error(
        "Failed to get scope information for scope 10.99.99.0 on DHCP server LAB-DC1."
    ).code == ErrorCode.REMOTING_FAILURE


def test_scripts_guard_the_null_pipeline_and_failed_lookups():
    """Every site sharing the shape of the two live-confirmed gpo_report_json
    bugs. Asserted against the script source because the trap is in PowerShell
    semantics, which no Python test can execute."""
    from app.remoting import executor

    rsop = executor._SCRIPTS["gpo_rsop_gpresult"]
    # An RSoP with zero applied GPOs: absent XML element -> $null -> one [null] row.
    assert "$xml.Rsop.ComputerResults.Gpo | Where-Object { $_ }" in rsop
    assert "$xml.Rsop.UserResults.Gpo | Where-Object { $_ }" in rsop

    by_target = executor._SCRIPTS["gpo_links_by_target"]
    assert "-ErrorAction Stop" in by_target                      # missing target must not fabricate
    assert 'throw "Target not found' in by_target
    assert "$result.GpoLinks | Where-Object { $_.GpoId }" in by_target  # no phantom link

    scan = executor._SCRIPTS["gpo_analyze_scan"]
    # A failed report must reach the per-GPO catch, not build a blank row.
    assert "Get-GPOReport -Guid $g.Id -ReportType Xml -ErrorAction Stop" in scan

    status = executor._SCRIPTS["gpo_set_status"]
    assert "Get-GPO -Guid $Guid -ErrorAction Stop" in status
    assert 'throw "GPO not found' in status


def test_our_own_not_found_throws_classify_as_notfound():
    """The guards added to the scripts throw "GPO not found: x" / "Target not
    found: x". No existing marker matched that wording, so a guard written
    specifically to report a missing object classified as RemotingFailure."""
    from app.remoting.errors import ErrorCode, classify_ps_error

    assert classify_ps_error("GPO not found: No Such GPO").code == ErrorCode.NOT_FOUND
    assert classify_ps_error("Target not found: OU=X,DC=y").code == ErrorCode.NOT_FOUND


def test_gpo_import_is_confirm_guarded_like_gpo_restore():
    """Import-GPO overwrites the target GPO's settings exactly like Restore-GPO,
    which is destructive_target-guarded. gpo_import lacked the guard, so a single
    non-dry-run call could overwrite a production GPO with no confirm."""

    from app.remoting import gate

    entries = {e["tool"]: e for e in gate.WRITE_CATALOG.get("gpo", [])}
    assert entries["gpo_import"]["destructive"] is True
    assert entries["gpo_restore"]["destructive"] is True
