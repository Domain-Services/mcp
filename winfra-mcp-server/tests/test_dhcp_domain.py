"""Tests for DHCP live-domain tools: read parsing, pagination, write gate/dry-run."""

import pytest

from app import config
from app.remoting import ErrorCode, RemotingError
from app.tools import dhcp_domain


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
        monkeypatch.setenv("AD_DEFAULT_SERVER", "dhcp01")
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
    dhcp_domain.register_dhcp_domain_tools(m)
    return m


def test_list_servers(mcp, monkeypatch):
    monkeypatch.setattr(dhcp_domain, "run_cmdlet", lambda server, cmdlet, params=None: [{"DnsName": "dhcp01"}])
    result = mcp.tools["dhcp_list_servers"]()
    assert result["data"] == [{"DnsName": "dhcp01"}]
    assert result["target_server"] == "dhcp01"
    assert result["errors"] == []


def test_list_scopes(mcp, monkeypatch):
    monkeypatch.setattr(dhcp_domain, "run_cmdlet",
                         lambda server, cmdlet, params=None: {"ScopeId": "10.1.1.0"})
    result = mcp.tools["dhcp_list_scopes"](server="dhcp02")
    assert result["data"] == [{"ScopeId": "10.1.1.0"}]
    assert result["target_server"] == "dhcp02"


def test_list_scopes_error_lands_in_envelope(mcp, monkeypatch):
    def raiser(server, cmdlet, params=None):
        raise RemotingError(ErrorCode.TIMEOUT, "timed out", server)
    monkeypatch.setattr(dhcp_domain, "run_cmdlet", raiser)
    result = mcp.tools["dhcp_list_scopes"]()
    assert result["data"] is None
    assert result["errors"][0]["code"] == "Timeout"


def test_get_scope_merges_options(mcp, monkeypatch):
    def fake(server, cmdlet, params=None):
        if cmdlet == "Get-DhcpServerv4Scope":
            assert params == {"ScopeId": "10.1.1.0"}
            return {"ScopeId": "10.1.1.0", "State": "Active"}
        if cmdlet == "Get-DhcpServerv4OptionValue":
            return [{"OptionId": 6, "Value": ["10.1.1.1"]}]
        raise AssertionError(f"unexpected cmdlet {cmdlet}")
    monkeypatch.setattr(dhcp_domain, "run_cmdlet", fake)
    result = mcp.tools["dhcp_get_scope"](scope_id="10.1.1.0")
    assert result["data"]["scope"] == {"ScopeId": "10.1.1.0", "State": "Active"}
    assert result["data"]["options"] == [{"OptionId": 6, "Value": ["10.1.1.1"]}]
    assert result["errors"] == []


def test_scope_statistics_marks_above_90pct(mcp, monkeypatch):
    stats = [
        {"ScopeId": "10.1.1.0", "PercentageInUse": 95.5},
        {"ScopeId": "10.1.2.0", "PercentageInUse": 40.0},
    ]
    monkeypatch.setattr(dhcp_domain, "run_cmdlet", lambda server, cmdlet, params=None: stats)
    result = mcp.tools["dhcp_scope_statistics"]()
    assert result["data"]["scopes"] == stats
    assert result["data"]["summary"]["above_90pct"] == ["10.1.1.0"]


def test_list_leases_pagination_truncation(mcp, monkeypatch):
    leases = [{"IPAddress": f"10.1.1.{i}"} for i in range(10)]
    monkeypatch.setattr(dhcp_domain, "run_cmdlet",
                         lambda server, cmdlet, params=None: leases)
    result = mcp.tools["dhcp_list_leases"](scope_id="10.1.1.0", limit=3, offset=2)
    assert result["data"] == leases[2:5]
    assert result["truncated"] is True

    result = mcp.tools["dhcp_list_leases"](scope_id="10.1.1.0")
    assert result["truncated"] is False


def test_list_reservations(mcp, monkeypatch):
    monkeypatch.setattr(dhcp_domain, "run_cmdlet",
                         lambda server, cmdlet, params=None: {"IPAddress": "10.1.1.5"})
    result = mcp.tools["dhcp_list_reservations"](scope_id="10.1.1.0")
    assert result["data"] == [{"IPAddress": "10.1.1.5"}]


def test_list_options_level_precedence(mcp, monkeypatch):
    seen = []

    def fake(server, cmdlet, params=None):
        seen.append(params)
        return []
    monkeypatch.setattr(dhcp_domain, "run_cmdlet", fake)
    mcp.tools["dhcp_list_options"]()
    mcp.tools["dhcp_list_options"](scope_id="10.1.1.0")
    mcp.tools["dhcp_list_options"](scope_id="10.1.1.0", policy_name="p1")
    assert seen[0] is None
    assert seen[1] == {"ScopeId": "10.1.1.0"}
    assert seen[2] == {"PolicyName": "p1"}


def test_list_policies(mcp, monkeypatch):
    monkeypatch.setattr(dhcp_domain, "run_cmdlet", lambda server, cmdlet, params=None: [{"Name": "p1"}])
    result = mcp.tools["dhcp_list_policies"]()
    assert result["data"] == [{"Name": "p1"}]


def test_list_superscopes(mcp, monkeypatch):
    monkeypatch.setattr(dhcp_domain, "run_cmdlet", lambda server, cmdlet, params=None: [{"SuperscopeName": "s1"}])
    result = mcp.tools["dhcp_list_superscopes"]()
    assert result["data"] == [{"SuperscopeName": "s1"}]


def test_failover_status(mcp, monkeypatch):
    monkeypatch.setattr(dhcp_domain, "run_cmdlet",
                         lambda server, cmdlet, params=None: {"Name": "fo1", "State": "Normal"})
    result = mcp.tools["dhcp_failover_status"]()
    assert result["data"] == [{"Name": "fo1", "State": "Normal"}]


def test_list_exclusions(mcp, monkeypatch):
    monkeypatch.setattr(dhcp_domain, "run_cmdlet",
                         lambda server, cmdlet, params=None: {"StartRange": "10.1.1.1", "EndRange": "10.1.1.10"})
    result = mcp.tools["dhcp_list_exclusions"](scope_id="10.1.1.0")
    assert result["data"] == [{"StartRange": "10.1.1.1", "EndRange": "10.1.1.10"}]


def test_server_bindings(mcp, monkeypatch):
    monkeypatch.setattr(dhcp_domain, "run_cmdlet",
                         lambda server, cmdlet, params=None: [{"InterfaceAlias": "Ethernet", "BindingState": False}])
    result = mcp.tools["dhcp_server_bindings"]()
    assert result["data"] == [{"InterfaceAlias": "Ethernet", "BindingState": False}]


def test_server_settings(mcp, monkeypatch):
    monkeypatch.setattr(dhcp_domain, "run_cmdlet",
                         lambda server, cmdlet, params=None: {"ConflictDetectionAttempts": 0, "IsAuthorized": True})
    result = mcp.tools["dhcp_server_settings"]()
    assert result["data"] == {"ConflictDetectionAttempts": 0, "IsAuthorized": True}


def test_domain_scope_health_rollup(mcp, monkeypatch):
    def fake(server, cmdlet, params=None):
        if cmdlet == "Get-DhcpServerInDC":
            return [{"DnsName": "dhcp01"}, {"DnsName": "dhcp02"}]
        if cmdlet == "Get-DhcpServerv4ScopeStatistics":
            if server == "dhcp01":
                return [{"ScopeId": "10.1.1.0", "PercentageInUse": 95.5}]
            raise RemotingError(ErrorCode.TIMEOUT, "timed out", server)
        raise AssertionError(f"unexpected cmdlet {cmdlet}")
    monkeypatch.setattr(dhcp_domain, "run_cmdlet", fake)
    result = mcp.tools["dhcp_domain_scope_health"]()
    assert result["data"]["dhcp01"]["summary"]["above_90pct"] == ["10.1.1.0"]
    assert "dhcp02" not in result["data"]
    assert result["errors"][0]["server"] == "dhcp02"


def test_server_health(mcp, monkeypatch):
    monkeypatch.setattr(dhcp_domain, "run_script",
                         lambda server, name, params=None: {"ServiceStatus": "Running"})
    result = mcp.tools["dhcp_server_health"]()
    assert result["data"] == {"ServiceStatus": "Running"}


def test_server_health_error(mcp, monkeypatch):
    def raiser(server, name, params=None):
        raise RemotingError(ErrorCode.ACCESS_DENIED, "denied", server)
    monkeypatch.setattr(dhcp_domain, "run_script", raiser)
    result = mcp.tools["dhcp_server_health"]()
    assert result["data"] is None
    assert result["errors"][0]["code"] == "AccessDenied"


# ---------------------------------------------------------------------------
# Write tools
# ---------------------------------------------------------------------------

def test_write_tools_not_registered_when_gate_closed(domain_settings):
    domain_settings()
    m = FakeMCP()
    dhcp_domain.register_dhcp_domain_write_tools(m)
    assert m.tools == {}


def test_add_reservation_dry_run(domain_settings, monkeypatch):
    domain_settings(MCP_ENABLE_WRITES="true", MCP_ENABLE_WRITES_DHCP="true")
    m = FakeMCP()
    dhcp_domain.register_dhcp_domain_write_tools(m)
    result = m.tools["dhcp_add_reservation"](
        scope_id="10.1.1.0", ip_address="10.1.1.50", client_id="00-11-22-33-44-55", dry_run=True
    )
    assert result["data"]["dry_run"] is True
    assert result["data"]["cmdlet"] == "Add-DhcpServerv4Reservation"
    assert result["data"]["parameters"] == {
        "ScopeId": "10.1.1.0", "IPAddress": "10.1.1.50", "ClientId": "00-11-22-33-44-55",
    }


def test_remove_reservation_confirm_mismatch_blocked(domain_settings, monkeypatch):
    domain_settings(MCP_ENABLE_WRITES="true", MCP_ENABLE_WRITES_DHCP="true")
    m = FakeMCP()
    calls = []
    monkeypatch.setattr(dhcp_domain, "run_cmdlet", lambda server, cmdlet, params=None, **kw: calls.append(1))
    dhcp_domain.register_dhcp_domain_write_tools(m)

    blocked = m.tools["dhcp_remove_reservation"](ip_address="10.1.1.50", dry_run=False, confirm="wrong")
    assert blocked["data"] is None
    assert blocked["errors"][0]["code"] == "Unsupported"
    assert calls == []

    ok = m.tools["dhcp_remove_reservation"](ip_address="10.1.1.50", dry_run=True)
    assert ok["data"]["dry_run"] is True
    assert ok["data"]["parameters"] == {"IPAddress": "10.1.1.50"}


def test_delete_lease_confirm_mismatch_blocked(domain_settings):
    domain_settings(MCP_ENABLE_WRITES="true", MCP_ENABLE_WRITES_DHCP="true")
    m = FakeMCP()
    dhcp_domain.register_dhcp_domain_write_tools(m)
    blocked = m.tools["dhcp_delete_lease"](ip_address="10.1.1.50", dry_run=False, confirm="")
    assert blocked["errors"][0]["code"] == "Unsupported"


def test_set_scope_state_dry_run(domain_settings):
    domain_settings(MCP_ENABLE_WRITES="true", MCP_ENABLE_WRITES_DHCP="true")
    m = FakeMCP()
    dhcp_domain.register_dhcp_domain_write_tools(m)
    result = m.tools["dhcp_set_scope_state"](scope_id="10.1.1.0", state="Inactive")
    assert result["data"]["parameters"] == {"ScopeId": "10.1.1.0", "State": "Inactive"}


def test_set_scope_state_confirm_mismatch_blocked(domain_settings):
    domain_settings(MCP_ENABLE_WRITES="true", MCP_ENABLE_WRITES_DHCP="true")
    m = FakeMCP()
    dhcp_domain.register_dhcp_domain_write_tools(m)
    blocked = m.tools["dhcp_set_scope_state"](
        scope_id="10.1.1.0", state="Inactive", dry_run=False, confirm="wrong"
    )
    assert blocked["data"] is None
    assert blocked["errors"][0]["code"] == "Unsupported"


def test_replicate_failover_dry_run(domain_settings):
    domain_settings(MCP_ENABLE_WRITES="true", MCP_ENABLE_WRITES_DHCP="true")
    m = FakeMCP()
    dhcp_domain.register_dhcp_domain_write_tools(m)
    result = m.tools["dhcp_replicate_failover"](failover_name="fo1")
    assert result["data"]["cmdlet"] == "Invoke-DhcpServerv4FailoverReplication"
    assert result["data"]["parameters"] == {"Name": "fo1", "Force": True}


def test_dhcp_find_scope_matches_by_name_across_servers(mcp, monkeypatch):
    """'how many free IPs in BGU' must work without naming a DHCP server."""
    monkeypatch.setattr(dhcp_domain, "run_cmdlet",
                        lambda s, c, p=None: [{"DnsName": "dhcp1.corp.local"},
                                              {"DnsName": "dhcp2.corp.local"}])
    per_server = {
        "dhcp1.corp.local": [
            {"scopeId": "10.1.0.0", "name": "BGU Campus Wifi", "description": "",
             "state": "Active", "addressesFree": 42, "addressesInUse": 200, "percentageInUse": 82.6},
            {"scopeId": "10.2.0.0", "name": "Tel Aviv Lab", "description": "",
             "state": "Active", "addressesFree": 900, "addressesInUse": 5, "percentageInUse": 0.5},
        ],
        "dhcp2.corp.local": [
            {"scopeId": "10.9.0.0", "name": "Staff", "description": "bgu admin block",
             "state": "Active", "addressesFree": 3, "addressesInUse": 250, "percentageInUse": 98.8},
        ],
    }
    monkeypatch.setattr(dhcp_domain, "run_script", lambda srv, name: per_server[srv])
    result = mcp.tools["dhcp_find_scope"](query="bgu")
    names = [r["name"] for r in result["data"]]
    assert names == ["Staff", "BGU Campus Wifi"]           # fullest first
    assert result["data"][0]["server"] == "dhcp2.corp.local"
    assert result["data"][1]["addressesFree"] == 42
    assert "Tel Aviv Lab" not in names


def test_dhcp_find_scope_empty_query_returns_all(mcp, monkeypatch):
    monkeypatch.setattr(dhcp_domain, "run_cmdlet",
                        lambda s, c, p=None: [{"DnsName": "dhcp1.corp.local"}])
    monkeypatch.setattr(dhcp_domain, "run_script", lambda srv, name: [
        {"scopeId": "10.1.0.0", "name": "A", "percentageInUse": 10},
        {"scopeId": "10.2.0.0", "name": "B", "percentageInUse": 90},
    ])
    result = mcp.tools["dhcp_find_scope"]()
    assert [r["name"] for r in result["data"]] == ["B", "A"]


def test_dhcp_server_health_projects_statistics(mcp, monkeypatch):
    """Measured on the lab DC: 7,829 B of which Statistics alone was 7,637 B,
    because registered-script bodies bypass run_cmdlet's Cim* stripping and the
    raw Get-DhcpServerv4Statistics object was assigned straight through."""
    fake = {"ServiceStatus": "Running",
            "Statistics": {"totalScopes": 1, "addressesInUse": 0, "percentageInUse": 0},
            "Failover": []}
    monkeypatch.setattr(dhcp_domain, "run_script", lambda s, n: fake)
    r = mcp.tools["dhcp_server_health"]()
    assert r["data"]["Statistics"]["totalScopes"] == 1
    import json as _json
    assert "CimClass" not in _json.dumps(r)
