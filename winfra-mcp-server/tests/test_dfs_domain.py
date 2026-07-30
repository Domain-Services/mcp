"""Tests for the DFS namespace (DFS-N + DFS-R) tools."""

import pytest

from app import config
from app.remoting import gate as gate_mod
from app.tools import dfs_domain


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
    domain_settings()
    m = FakeMCP()
    dfs_domain.register_dfs_domain_tools(m)
    return m


# ---------------------------------------------------------------------------
# Read tools: parsing fake JSON
# ---------------------------------------------------------------------------

def test_dfsn_list_namespaces(mcp, monkeypatch):
    monkeypatch.setattr(
        dfs_domain, "run_cmdlet",
        lambda server, cmdlet, params: [{"Path": "\\\\corp\\ns1"}, {"Path": "\\\\corp\\ns2"}],
    )
    result = mcp.tools["dfsn_list_namespaces"]()
    assert result["data"] == [{"Path": "\\\\corp\\ns1"}, {"Path": "\\\\corp\\ns2"}]
    assert result["errors"] == []


def test_dfsn_get_namespace(mcp, monkeypatch):
    def fake_run_cmdlet(server, cmdlet, params):
        if cmdlet == "Get-DfsnRoot":
            return {"Path": params["Path"], "Type": "DomainV2"}
        if cmdlet == "Get-DfsnRootTarget":
            return [{"TargetPath": "\\\\dc01\\ns1"}]
        raise AssertionError(f"unexpected cmdlet {cmdlet}")

    monkeypatch.setattr(dfs_domain, "run_cmdlet", fake_run_cmdlet)
    result = mcp.tools["dfsn_get_namespace"](path="\\\\corp\\ns1")
    assert result["data"]["root"] == [{"Path": "\\\\corp\\ns1", "Type": "DomainV2"}]
    assert result["data"]["targets"] == [{"TargetPath": "\\\\dc01\\ns1"}]
    assert result["errors"] == []


def test_dfsn_list_folders(mcp, monkeypatch):
    seen = {}

    def fake_run_cmdlet(server, cmdlet, params):
        seen["path"] = params["Path"]
        return [{"Path": "\\\\corp\\ns1\\folderA"}]

    monkeypatch.setattr(dfs_domain, "run_cmdlet", fake_run_cmdlet)
    result = mcp.tools["dfsn_list_folders"](namespace_path="\\\\corp\\ns1")
    assert seen["path"] == "\\\\corp\\ns1\\*"
    assert result["data"] == [{"Path": "\\\\corp\\ns1\\folderA"}]


def test_dfsn_list_folder_targets(mcp, monkeypatch):
    monkeypatch.setattr(
        dfs_domain, "run_cmdlet",
        lambda server, cmdlet, params: [{"TargetPath": "\\\\srv1\\share"}],
    )
    result = mcp.tools["dfsn_list_folder_targets"](folder_path="\\\\corp\\ns1\\folderA")
    assert result["data"] == [{"TargetPath": "\\\\srv1\\share"}]


def test_dfsn_get_referral_settings(mcp, monkeypatch):
    def fake_run_cmdlet(server, cmdlet, params):
        if cmdlet == "Get-DfsnRoot":
            return {"Path": params["Path"], "EnableSiteCosting": True}
        if cmdlet == "Get-DfsnFolder":
            return {"Path": params["Path"], "TimeToLiveSec": 300}
        raise AssertionError(cmdlet)

    monkeypatch.setattr(dfs_domain, "run_cmdlet", fake_run_cmdlet)
    result = mcp.tools["dfsn_get_referral_settings"](
        namespace_path="\\\\corp\\ns1", folder_path="\\\\corp\\ns1\\folderA"
    )
    assert result["data"]["root"]["EnableSiteCosting"] is True
    assert result["data"]["folder"]["TimeToLiveSec"] == 300


def test_dfsn_get_referral_settings_no_folder(mcp, monkeypatch):
    monkeypatch.setattr(
        dfs_domain, "run_cmdlet",
        lambda server, cmdlet, params: {"Path": params["Path"]},
    )
    result = mcp.tools["dfsn_get_referral_settings"](namespace_path="\\\\corp\\ns1")
    assert result["data"]["folder"] is None


def test_dfsr_list_replication_groups(mcp, monkeypatch):
    monkeypatch.setattr(
        dfs_domain, "run_cmdlet",
        lambda server, cmdlet, params: [{"GroupName": "RG1"}],
    )
    result = mcp.tools["dfsr_list_replication_groups"]()
    assert result["data"] == [{"GroupName": "RG1"}]


def test_dfsr_list_members_scoped_and_all(mcp, monkeypatch):
    seen = {}

    def fake_run_cmdlet(server, cmdlet, params):
        seen["params"] = params
        return [{"ComputerName": "dc01"}]

    monkeypatch.setattr(dfs_domain, "run_cmdlet", fake_run_cmdlet)
    mcp.tools["dfsr_list_members"](group_name="RG1")
    assert seen["params"] == {"GroupName": "RG1"}
    mcp.tools["dfsr_list_members"]()
    assert seen["params"] == {}


def test_dfsr_list_connections(mcp, monkeypatch):
    monkeypatch.setattr(
        dfs_domain, "run_cmdlet",
        lambda server, cmdlet, params: [{"SourceComputerName": "dc01", "DestinationComputerName": "dc02"}],
    )
    result = mcp.tools["dfsr_list_connections"](group_name="RG1")
    assert result["data"][0]["SourceComputerName"] == "dc01"


def test_dfsr_list_replicated_folders(mcp, monkeypatch):
    monkeypatch.setattr(
        dfs_domain, "run_cmdlet",
        lambda server, cmdlet, params: [{"FolderName": "Data"}],
    )
    result = mcp.tools["dfsr_list_replicated_folders"](group_name="RG1")
    assert result["data"] == [{"FolderName": "Data"}]


# ---------------------------------------------------------------------------
# Backlog / health: registered-script partial failure -> errors[]
# ---------------------------------------------------------------------------

def test_dfsr_backlog_partial_failure(mcp, monkeypatch):
    monkeypatch.setattr(
        dfs_domain, "run_script",
        lambda server, name, params: [
            {"Source": "dc01", "Destination": "dc02", "BacklogCount": 0, "Error": None},
            {"Source": "dc02", "Destination": "dc03", "BacklogCount": None, "Error": "connection refused"},
        ],
    )
    result = mcp.tools["dfsr_backlog"](group_name="RG1")
    assert result["data"] == [{"Source": "dc01", "Destination": "dc02", "BacklogCount": 0, "Error": None}]
    assert len(result["errors"]) == 1
    assert result["errors"][0]["message"] == "connection refused"


def test_dfsr_member_state(mcp, monkeypatch):
    seen = {}

    def fake_run_cmdlet(server, cmdlet, params):
        seen["server"] = server
        seen["params"] = params
        return [{"ComputerName": "dc02", "State": "Normal"}]

    monkeypatch.setattr(dfs_domain, "run_cmdlet", fake_run_cmdlet)
    result = mcp.tools["dfsr_member_state"](member="dc02.corp.local", group_name="RG1")
    assert seen["server"] == "dc02.corp.local"
    assert seen["params"] == {"GroupName": "RG1"}
    assert result["data"] == [{"ComputerName": "dc02", "State": "Normal"}]


def test_dfsr_health_script_surfaces_get_dfsrstate_failures():
    # Get-DfsrState must not swallow its own errors into an empty StateSummary;
    # it has to propagate into the per-member Error field like Get-Service does.
    assert "Get-DfsrState -ComputerName $c -ErrorAction Stop" in dfs_domain._DFSR_HEALTH_SCRIPT
    assert "Get-DfsrState -ComputerName $c -ErrorAction SilentlyContinue" not in dfs_domain._DFSR_HEALTH_SCRIPT


def test_dfsr_health_partial_failure(mcp, monkeypatch):
    monkeypatch.setattr(
        dfs_domain, "run_script",
        lambda server, name, params: [
            {"ComputerName": "dc01", "ServiceStatus": "Running", "StateSummary": [], "Error": None},
            {"ComputerName": "dc02", "ServiceStatus": None, "StateSummary": [], "Error": "timed out"},
        ],
    )
    result = mcp.tools["dfsr_health"]()
    assert len(result["data"]) == 1
    assert result["data"][0]["ComputerName"] == "dc01"
    assert len(result["errors"]) == 1
    assert result["errors"][0]["message"] == "timed out"


# ---------------------------------------------------------------------------
# Write tools: gating, dry-run plan, destructive confirm
# ---------------------------------------------------------------------------

def test_write_tools_not_registered_when_gate_closed(domain_settings):
    domain_settings()
    m = FakeMCP()
    dfs_domain.register_dfs_domain_write_tools(m)
    assert "dfsn_new_namespace" not in m.tools
    assert "dfsr_force_sync" not in m.tools


def test_write_dry_run_planned(domain_settings, monkeypatch):
    domain_settings(MCP_ENABLE_WRITES="true", MCP_ENABLE_WRITES_DFS="true")
    m = FakeMCP()
    dfs_domain.register_dfs_domain_write_tools(m)

    result = m.tools["dfsn_new_namespace"](
        path="\\\\corp\\ns1", target_path="\\\\dc01\\ns1share", server="dc01", dry_run=True
    )
    assert result["data"]["dry_run"] is True
    assert result["data"]["cmdlet"] == "New-DfsnRoot"
    assert result["data"]["parameters"] == {
        "Path": "\\\\corp\\ns1",
        "TargetPath": "\\\\dc01\\ns1share",
        "Type": "DomainV2",
    }


def test_write_add_folder_target_dry_run(domain_settings):
    domain_settings(MCP_ENABLE_WRITES="true", MCP_ENABLE_WRITES_DFS="true")
    m = FakeMCP()
    dfs_domain.register_dfs_domain_write_tools(m)

    result = m.tools["dfsn_add_folder_target"](
        path="\\\\corp\\ns1\\folderA", target_path="\\\\srv2\\share", server="dc01"
    )
    assert result["data"]["dry_run"] is True
    assert result["data"]["cmdlet"] == "New-DfsnFolderTarget"


def test_destructive_remove_folder_target_confirm_mismatch_blocked(domain_settings, monkeypatch):
    domain_settings(MCP_ENABLE_WRITES="true", MCP_ENABLE_WRITES_DFS="true")
    m = FakeMCP()
    calls = []
    monkeypatch.setattr(gate_mod, "run_cmdlet", lambda *a, **k: calls.append(a) or {"ok": True})
    dfs_domain.register_dfs_domain_write_tools(m)

    blocked = m.tools["dfsn_remove_folder_target"](
        path="\\\\corp\\ns1\\folderA", target_path="\\\\srv2\\share",
        server="dc01", dry_run=False, confirm="wrong",
    )
    assert blocked["data"] is None
    assert blocked["errors"][0]["code"] == "Unsupported"
    assert calls == []

    ok = m.tools["dfsn_remove_folder_target"](
        path="\\\\corp\\ns1\\folderA", target_path="\\\\srv2\\share",
        server="dc01", dry_run=False, confirm="\\\\srv2\\share",
    )
    assert ok["data"]["dry_run"] is False
    assert calls


def test_destructive_force_sync_confirm_mismatch_blocked(domain_settings, monkeypatch):
    domain_settings(MCP_ENABLE_WRITES="true", MCP_ENABLE_WRITES_DFS="true")
    m = FakeMCP()
    monkeypatch.setattr(gate_mod, "run_cmdlet", lambda *a, **k: {"ok": True})
    dfs_domain.register_dfs_domain_write_tools(m)

    blocked = m.tools["dfsr_force_sync"](group_name="RG1", source_computer="fs01",
                                         destination_computer="fs02", dry_run=False, confirm="RG-other")
    assert blocked["data"] is None
    assert blocked["errors"][0]["code"] == "Unsupported"

    ok = m.tools["dfsr_force_sync"](group_name="RG1", source_computer="fs01",
                                    destination_computer="fs02", dry_run=False, confirm="RG1")
    assert ok["data"]["dry_run"] is False
    assert ok["data"]["cmdlet"] == "Sync-DfsReplicationGroup"


def test_write_set_schedule_dry_run(domain_settings):
    domain_settings(MCP_ENABLE_WRITES="true", MCP_ENABLE_WRITES_DFS="true")
    m = FakeMCP()
    dfs_domain.register_dfs_domain_write_tools(m)

    result = m.tools["dfsr_set_schedule"](group_name="RG1", enabled=False, server="dc01")
    assert result["data"]["parameters"] == {"GroupName": "RG1", "Enabled": False}


def test_write_force_poll_dry_run(domain_settings):
    domain_settings(MCP_ENABLE_WRITES="true", MCP_ENABLE_WRITES_DFS="true")
    m = FakeMCP()
    dfs_domain.register_dfs_domain_write_tools(m)

    result = m.tools["dfsr_force_poll"](member="dc02.corp.local")
    assert result["data"]["dry_run"] is True
    assert result["data"]["cmdlet"] == "Update-DfsrConfigurationFromAD"
    assert result["data"]["parameters"] == {}


# ---------------------------------------------------------------------------
# DFSR payload handling, using shapes captured from a live DC (ds.team) whose
# DFSR role runs SYSVOL replication: replication group "Domain System Volume",
# replicated folder "SYSVOL Share", 0 connections (single-DC domain).
# ---------------------------------------------------------------------------

def test_dfsr_health_healthy_member_passes_through(mcp, monkeypatch):
    real_shape = [{
        "ComputerName": "DC1.ds.team",
        "ServiceStatus": "Running",
        "StateSummary": [{"State": "Normal", "Count": 1}],
        "Error": None,
    }]
    monkeypatch.setattr(dfs_domain, "run_script", lambda *a, **k: real_shape)
    result = mcp.tools["dfsr_health"]()
    assert result["errors"] == []
    assert result["data"][0]["ComputerName"] == "DC1.ds.team"
    assert result["data"][0]["StateSummary"][0]["State"] == "Normal"


def test_dfsr_health_get_dfsrstate_failure_is_an_error_not_a_healthy_member(mcp, monkeypatch):
    """Regression: Get-DfsrState used to run with -ErrorAction SilentlyContinue,
    so a hard failure returned Error=$null with an empty StateSummary and
    _split_per_item_errors counted it as a SUCCESS. It must land in errors."""
    monkeypatch.setattr(dfs_domain, "run_script", lambda *a, **k: [
        {"ComputerName": "DC1.ds.team", "ServiceStatus": "Running",
         "StateSummary": [{"State": "Normal", "Count": 1}], "Error": None},
        {"ComputerName": "DC2.ds.team", "ServiceStatus": None,
         "StateSummary": [], "Error": "Access is denied to DC2.ds.team"},
    ])
    result = mcp.tools["dfsr_health"]()
    assert [d["ComputerName"] for d in result["data"]] == ["DC1.ds.team"]
    assert len(result["errors"]) == 1
    assert "DC2.ds.team" in result["errors"][0]["message"]


def test_dfsr_health_missing_rsat_module_surfaces_as_unsupported(mcp, monkeypatch):
    """Confirmed on the live DC: DFSR role running but RSAT-DFS-Mgmt-Con absent,
    so the script's first Get-DfsrMember call fails for the whole invocation."""
    from app.remoting import ErrorCode
    from app.remoting.errors import classify_ps_error

    def boom(*a, **k):
        raise classify_ps_error(
            "The term 'Get-DfsrMember' is not recognized as the name of a cmdlet, "
            "function, script file, or operable program.", server="lab-DC1")
    monkeypatch.setattr(dfs_domain, "run_script", boom)
    result = mcp.tools["dfsr_health"]()
    assert result["errors"][0]["code"] == ErrorCode.UNSUPPORTED.value
    assert "RSAT-DFS-Mgmt-Con" in result["errors"][0]["message"]


def test_dfs_target_precedence():
    """The DFS module usually lives on a file server, not a DC. Every dfs tool
    used to fall straight back to AD_DEFAULT_SERVER, so on such a domain all 12
    failed with a missing-cmdlet error and the only workaround was passing
    server= on every call."""
    from app import config
    from app.tools.dfs_domain import _dfs_target

    orig = (config.settings.dfs_server, config.settings.default_server)
    try:
        config.settings.default_server = "dc1.corp.local"
        config.settings.dfs_server = "fs1.corp.local"
        assert _dfs_target("") == "fs1.corp.local"           # DFS_DEFAULT_SERVER wins over the DC
        assert _dfs_target("other.corp.local") == "other.corp.local"  # explicit arg wins over both
        config.settings.dfs_server = None
        assert _dfs_target("") == "dc1.corp.local"           # unset -> old behaviour, unchanged
    finally:
        config.settings.dfs_server, config.settings.default_server = orig


def test_cim_double_hop_classifies_as_access_denied():
    """Verified live on lab-DFS1: with the DFS role installed and WinRM up,
    every domain-wide DFS read failed under NTLM with this message, because the
    cmdlets query AD from the target host -- a second hop an NTLM session cannot
    make. Reporting it as RemotingFailure sends an operator to the network
    instead of to delegation."""
    from app.remoting.errors import ErrorCode, classify_ps_error

    msg = ('Can\'t enumerate DFS namespaces in "ds.team" domain\n; '
           'Access to a CIM resource was not available to the client.')
    assert classify_ps_error(msg).code == ErrorCode.ACCESS_DENIED


def test_per_item_errors_are_classified_not_hardcoded():
    """dfsr_health/dfsr_backlog collect per-member failures from the script's own
    try/catch. Those were all reported as RemotingFailure regardless of cause --
    and the most common cause is the Kerberos double-hop, i.e. AccessDenied."""
    from app.tools.dfs_domain import _split_per_item_errors

    rows = [
        {"ComputerName": "fs1", "Error": None},
        {"ComputerName": "fs2", "Error": "Access is denied."},
        {"ComputerName": "fs3", "Error": "The requested object could not be found."},
        {"ComputerName": "fs4", "Error": "The network path was unreachable."},
    ]
    data, errors = _split_per_item_errors(rows, "dfs1.corp.local")
    assert [d["ComputerName"] for d in data] == ["fs1"]
    assert [e["code"] for e in errors] == ["AccessDenied", "NotFound", "RemotingFailure"]
