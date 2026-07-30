"""Tests for the DNS domain namespace tools (reads + gated writes)."""

import json

import pytest

from app import config
from app.tools import dns_domain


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
    dns_domain.register_dns_domain_tools(m)
    return m


@pytest.fixture
def write_mcp(domain_settings):
    domain_settings(
        AD_DEFAULT_SERVER="dc01",
        AD_DC_LIST="dc01,dc02,dc03",
        MCP_ENABLE_WRITES="true",
        MCP_ENABLE_WRITES_DNS="true",
    )
    m = FakeMCP()
    dns_domain.register_dns_domain_write_tools(m)
    return m


# ---------------------------------------------------------------------------
# Reads
# ---------------------------------------------------------------------------

def test_dns_list_servers_partial_failure(mcp, monkeypatch):
    def fake_list_dcs(server=None):
        return ["dc01", "dc02", "dc03"]

    def fake_run_cmdlet(server, cmdlet, params=None, **kw):
        assert cmdlet == "Get-DnsServerSetting"
        if server == "dc02":
            from app.remoting import ErrorCode, RemotingError
            raise RemotingError(ErrorCode.TIMEOUT, "timed out", server)
        return {"ok": True, "MajorVersion": 10}

    monkeypatch.setattr(dns_domain, "list_domain_controllers", fake_list_dcs)
    monkeypatch.setattr(dns_domain, "run_cmdlet", fake_run_cmdlet)

    result = mcp.tools["dns_list_servers"]()
    reachable = {r["server"]: r["reachable"] for r in result["data"]}
    assert reachable == {"dc01": True, "dc03": True}
    # version comes from the default projection; -All returned the whole settings
    # blob (2,617 B measured) just to prove the host answered.
    assert all(r.get("version") == 10 for r in result["data"])
    assert len(result["errors"]) == 1
    assert result["errors"][0]["server"] == "dc02"
    assert result["errors"][0]["code"] == "Timeout"


def test_dns_list_zones_parses_and_paginates(mcp, monkeypatch):
    zones = [{"ZoneName": f"zone{i}.corp.local", "ZoneType": "Primary"} for i in range(5)]
    monkeypatch.setattr(dns_domain, "run_cmdlet", lambda server, cmdlet, params=None, **kw: zones)

    result = mcp.tools["dns_list_zones"](limit=2, offset=1)
    assert result["data"] == zones[1:3]
    assert result["truncated"] is True
    assert result["target_server"] == "dc01"


def test_dns_get_zone_soa(mcp, monkeypatch):
    """One round trip now (was two), zone fetched BY NAME on the server (was: pull
    every zone and pick one in Python), and the SOA is projected rather than
    returned as a nested CIM object. Measured 4,231 B -> 524 B on the lab DC."""
    seen = {}

    def fake_run_script(server, name, params=None):
        seen.update({"script": name, **(params or {})})
        return {
            "zone": {"zoneName": "corp.local", "zoneType": "Primary"},
            "soa": {"primaryServer": "dc1.corp.local.", "serialNumber": 42},
        }

    monkeypatch.setattr(dns_domain, "run_script", fake_run_script)
    result = mcp.tools["dns_get_zone"](zone_name="corp.local")
    assert seen == {"script": "dns_zone_detail", "ZoneName": "corp.local"}
    assert result["data"]["zone"]["zoneName"] == "corp.local"
    assert result["data"]["soa"]["serialNumber"] == 42
    assert "CimClass" not in json.dumps(result)


def test_dns_get_zone_not_found(mcp, monkeypatch):
    monkeypatch.setattr(dns_domain, "run_script",
                        lambda server, name, params=None: {"zone": None, "soa": None})
    result = mcp.tools["dns_get_zone"](zone_name="missing.local")
    assert result["data"]["zone"] is None
    assert any(e["code"] == "NotFound" for e in result["errors"])


def test_dns_zone_detail_script_surfaces_get_dnsserverzone_failures():
    """Regression: Get-DnsServerZone used to run inside a bare try/catch that
    swallowed EVERY failure (access denied, service down, timeout, genuine
    not-found) into $zone = $null, so dns_get_zone reported all of them as
    NotFound. The call must be allowed to throw so classify_ps_error can tell
    a real not-found apart from an operational failure."""
    from app.remoting import executor
    body = executor._SCRIPTS["dns_zone_detail"]
    assert "Get-DnsServerZone -Name $ZoneName -ErrorAction Stop" in body
    assert "catch { $zone = $null }" not in body


def test_dns_get_zone_access_denied_is_not_reported_as_not_found(mcp, monkeypatch):
    """An access-denied (or any other operational) failure fetching the zone
    must surface as its real error code, not be masked as NotFound."""
    def fake_run_script(server, name, params=None):
        from app.remoting import ErrorCode, RemotingError
        raise RemotingError(ErrorCode.ACCESS_DENIED, "Access is denied", server)

    monkeypatch.setattr(dns_domain, "run_script", fake_run_script)
    result = mcp.tools["dns_get_zone"](zone_name="corp.local")
    assert result["data"]["zone"] is None
    assert result["errors"][0]["code"] == "AccessDenied"


def test_dns_records_projected_script_surfaces_query_failures():
    """Regression: Get-DnsServerResourceRecord used to run with -ErrorAction
    SilentlyContinue, so a missing zone / access-denied / unavailable-service
    failure was swallowed into an empty @() -- dns_list_records then reported
    that as "this zone has zero records" instead of surfacing the error."""
    from app.remoting import executor
    body = executor._SCRIPTS["dns_records_projected"]
    assert "Get-DnsServerResourceRecord @p -ErrorAction Stop" in body
    assert "Get-DnsServerResourceRecord @p -ErrorAction SilentlyContinue" not in body


def test_dns_list_records_query_failure_is_an_error_not_an_empty_zone(mcp, monkeypatch):
    """A failed records query must land in errors, not come back as an empty
    but "successful" zero-record list."""
    def fake_run_script(server, name, params=None):
        from app.remoting import ErrorCode, RemotingError
        raise RemotingError(ErrorCode.NOT_FOUND,
                            "The zone corp.local was not found on server dc01.", server)

    monkeypatch.setattr(dns_domain, "run_script", fake_run_script)
    result = mcp.tools["dns_list_records"](zone_name="corp.local")
    assert result["data"] == []
    assert result["errors"][0]["code"] == "NotFound"


def test_dns_list_records_pushes_filters_down_to_the_dns_server(mcp, monkeypatch):
    """rr_type/name_contains used to be applied in Python AFTER pulling the whole
    zone; they are now bound parameters on Get-DnsServerResourceRecord, so a large
    zone is filtered before it crosses the wire.

    Measured on the lab DC: 20 records went from 31,564 B to 1,867 B (-94.1%),
    because RecordData is a nested CIM object that top-level Cim* stripping missed.
    """
    seen = {}

    def fake_run_script(server, name, params=None):
        seen.update({"script": name, **(params or {})})
        return [
            {"name": "www", "type": "A", "ttl": "00:10:00", "data": "10.0.0.1"},
            {"name": "mail", "type": "A", "ttl": "00:10:00", "data": "10.0.0.2"},
        ]

    monkeypatch.setattr(dns_domain, "run_script", fake_run_script)

    result = mcp.tools["dns_list_records"](zone_name="corp.local", rr_type="A",
                                           name_contains="w*")
    assert seen["script"] == "dns_records_projected"
    assert seen["ZoneName"] == "corp.local"
    assert seen["RRType"] == "A"            # pushed down, not filtered in Python
    assert seen["NameFilter"] == "w*"
    assert result["total"] == 2
    # The record's actual value is extracted from RecordData, not a CIM tree.
    assert result["data"][0] == {"name": "www", "type": "A", "ttl": "00:10:00", "data": "10.0.0.1"}
    assert "CimClass" not in json.dumps(result)

    result = mcp.tools["dns_list_records"](zone_name="corp.local", limit=1, offset=0)
    assert len(result["data"]) == 1
    assert result["truncated"] is True


def test_dns_query_record(mcp, monkeypatch):
    monkeypatch.setattr(
        dns_domain, "run_script",
        lambda server, name, params=None, **kw: {"NameHost": "www.corp.local", "IPAddress": "10.0.0.5"},
    )
    result = mcp.tools["dns_query_record"](name="www.corp.local", rr_type="A")
    assert result["data"]["IPAddress"] == "10.0.0.5"


def test_dns_list_forwarders(mcp, monkeypatch):
    monkeypatch.setattr(dns_domain, "run_cmdlet", lambda server, cmdlet, params=None, **kw: {"IPAddress": ["8.8.8.8"]})
    result = mcp.tools["dns_list_forwarders"]()
    assert result["data"]["IPAddress"] == ["8.8.8.8"]


def test_dns_root_hints(mcp, monkeypatch):
    # Now served by a projected registered script, not raw run_cmdlet.
    monkeypatch.setattr(dns_domain, "run_script",
                        lambda server, name: [{"nameServer": "a.root-servers.net.",
                                               "addresses": ["198.41.0.4"]}])
    result = mcp.tools["dns_root_hints"]()
    assert result["data"][0]["nameServer"] == "a.root-servers.net."


def test_dns_server_diagnostics(mcp, monkeypatch):
    monkeypatch.setattr(dns_domain, "run_cmdlet", lambda server, cmdlet, params=None, **kw: {"EnableLogFileRollover": False})
    result = mcp.tools["dns_server_diagnostics"]()
    assert result["data"]["EnableLogFileRollover"] is False


def test_dns_conditional_forwarder_health_partial_failure(mcp, monkeypatch):
    monkeypatch.setattr(dns_domain, "list_domain_controllers", lambda server=None: ["dc01", "dc02"])

    def fake_run_script(server, name, params=None, **kw):
        if server == "dc02":
            from app.remoting import ErrorCode, RemotingError
            raise RemotingError(ErrorCode.REMOTING_FAILURE, "boom", server)
        return {"zone": params["ZoneName"], "healthy": True}

    monkeypatch.setattr(dns_domain, "run_script", fake_run_script)
    result = mcp.tools["dns_conditional_forwarder_health"](
        zone_name="partner.example.com", probe_name="www.partner.example.com",
    )
    assert result["data"]["dc01"]["healthy"] is True
    assert len(result["errors"]) == 1
    assert result["errors"][0]["server"] == "dc02"


def test_dns_zone_aging_scavenging(mcp, monkeypatch):
    def fake_run_cmdlet(server, cmdlet, params=None, **kw):
        if cmdlet == "Get-DnsServerZoneAging":
            return [{"ZoneName": "corp.local", "AgingEnabled": True}]
        if cmdlet == "Get-DnsServerScavenging":
            return {"ScavengingState": True}
        raise AssertionError(cmdlet)

    monkeypatch.setattr(dns_domain, "run_cmdlet", fake_run_cmdlet)
    result = mcp.tools["dns_zone_aging_scavenging"]()
    assert result["data"]["aging"][0]["ZoneName"] == "corp.local"
    assert result["data"]["scavenging"]["ScavengingState"] is True


def test_dns_zone_transfer_settings(mcp, monkeypatch):
    zones = [{"ZoneName": "corp.local", "SecureSecondaries": "TransferToZoneNameServer",
              "SecondaryServers": ["10.0.0.2"], "Notify": "Notify"}]
    monkeypatch.setattr(dns_domain, "run_cmdlet", lambda server, cmdlet, params=None, **kw: zones)
    result = mcp.tools["dns_zone_transfer_settings"](zone_name="corp.local")
    assert result["data"]["SecondaryServers"] == ["10.0.0.2"]


def test_dns_delegations(mcp, monkeypatch):
    """Projected: NameServer/IPAddress were nested CIM objects, measured 6,138 B
    with 27 CIM keys for a handful of delegations -> 219 B on the lab DC."""
    monkeypatch.setattr(dns_domain, "run_script", lambda s, n, p=None: [
        {"childZone": "sub.corp.local.", "nameServers": ["ns1.corp.local."],
         "addresses": ["10.0.0.53"]}])
    result = mcp.tools["dns_delegations"](zone_name="corp.local")
    assert result["data"][0]["childZone"] == "sub.corp.local."
    assert result["data"][0]["addresses"] == ["10.0.0.53"]
    assert "CimClass" not in json.dumps(result)


def test_dns_server_settings(mcp, monkeypatch):
    def fake_run_cmdlet(server, cmdlet, params=None, **kw):
        if cmdlet == "Get-DnsServerSetting":
            return {"ServerName": "dc01"}
        if cmdlet == "Get-DnsServerRecursion":
            return {"Enable": True}
        raise AssertionError(cmdlet)

    monkeypatch.setattr(dns_domain, "run_cmdlet", fake_run_cmdlet)
    result = mcp.tools["dns_server_settings"]()
    assert result["data"]["settings"]["ServerName"] == "dc01"
    assert result["data"]["recursion"]["Enable"] is True


def test_dns_zone_serial_drift(mcp, monkeypatch):
    monkeypatch.setattr(dns_domain, "list_domain_controllers", lambda server=None: ["dc01", "dc02", "dc03"])

    def fake_run_cmdlet(server, cmdlet, params=None, **kw):
        if cmdlet == "Get-DnsServerZone":
            return [{"ZoneName": "corp.local", "ZoneType": "Primary"}]
        if cmdlet == "Get-DnsServerResourceRecord":
            serials = {"dc01": 100, "dc02": 100, "dc03": 95}
            return [{"RecordData": {"SerialNumber": serials[server]}}]
        raise AssertionError(cmdlet)

    monkeypatch.setattr(dns_domain, "run_cmdlet", fake_run_cmdlet)
    result = mcp.tools["dns_zone_serial_drift"]()
    drift = result["data"]["drift"]["corp.local"]
    assert drift["min"] == 95
    assert drift["max"] == 100
    assert drift["drift"] == 5
    assert drift["outliers"] == ["dc03"]


def test_dns_zone_serial_drift_partial_failure(mcp, monkeypatch):
    monkeypatch.setattr(dns_domain, "list_domain_controllers", lambda server=None: ["dc01", "dc02"])

    def fake_run_cmdlet(server, cmdlet, params=None, **kw):
        if server == "dc02":
            from app.remoting import ErrorCode, RemotingError
            raise RemotingError(ErrorCode.TIMEOUT, "timed out", server)
        if cmdlet == "Get-DnsServerZone":
            return [{"ZoneName": "corp.local", "ZoneType": "Primary"}]
        if cmdlet == "Get-DnsServerResourceRecord":
            return [{"RecordData": {"SerialNumber": 100}}]
        raise AssertionError(cmdlet)

    monkeypatch.setattr(dns_domain, "run_cmdlet", fake_run_cmdlet)
    result = mcp.tools["dns_zone_serial_drift"]()
    assert "dc01" in result["data"]["per_server"]
    assert len(result["errors"]) == 1
    assert result["errors"][0]["server"] == "dc02"


# ---------------------------------------------------------------------------
# Writes
# ---------------------------------------------------------------------------

def test_dns_add_record_dry_run(write_mcp):
    result = write_mcp.tools["dns_add_record"](
        zone_name="corp.local", name="www", record_type="A", data="10.0.0.5", dry_run=True,
    )
    assert result["data"]["dry_run"] is True
    assert result["data"]["cmdlet"] == "Add-DnsServerResourceRecordA"
    assert result["data"]["parameters"]["IPv4Address"] == "10.0.0.5"


def test_dns_add_record_unsupported_type(write_mcp):
    result = write_mcp.tools["dns_add_record"](
        zone_name="corp.local", name="www", record_type="MX", data="mail.corp.local", dry_run=True,
    )
    assert result["errors"][0]["code"] == "Unsupported"


def test_dns_update_record_dry_run(write_mcp):
    result = write_mcp.tools["dns_update_record"](
        zone_name="corp.local", name="www", record_type="A", new_data="10.0.0.9", dry_run=True,
    )
    assert result["data"]["dry_run"] is True
    assert result["data"]["parameters"]["NewData"] == "10.0.0.9"


def test_dns_remove_record_confirm_mismatch_blocked(write_mcp):
    result = write_mcp.tools["dns_remove_record"](
        zone_name="corp.local", name="www", record_type="A", dry_run=False, confirm="wrong",
    )
    assert result["data"] is None
    assert result["errors"][0]["code"] == "Unsupported"


def test_dns_remove_record_confirm_match_executes(write_mcp, monkeypatch):
    # plan_or_run's non-dry-run path calls run_cmdlet via app.remoting.gate's own import.
    from app.remoting import gate as gate_mod
    monkeypatch.setattr(gate_mod, "run_cmdlet", lambda server, cmdlet, params=None, **kw: {"removed": True})
    result = write_mcp.tools["dns_remove_record"](
        zone_name="corp.local", name="www", record_type="A", dry_run=False, confirm="www",
    )
    assert result["data"]["dry_run"] is False
    assert result["data"]["result"]["removed"] is True


def test_dns_create_zone_dry_run(write_mcp):
    result = write_mcp.tools["dns_create_zone"](zone_name="new.corp.local", replication_scope="Forest", dry_run=True)
    assert result["data"]["parameters"]["ReplicationScope"] == "Forest"


def test_dns_create_zone_file_backed(write_mcp):
    result = write_mcp.tools["dns_create_zone"](
        zone_name="new.corp.local", replication_scope="None", dry_run=True,
    )
    assert "ReplicationScope" not in result["data"]["parameters"]
    assert result["data"]["parameters"]["ZoneFile"] == "new.corp.local.dns"

    result = write_mcp.tools["dns_create_zone"](
        zone_name="new.corp.local", zone_file="custom.dns", dry_run=True,
    )
    assert result["data"]["parameters"]["ZoneFile"] == "custom.dns"


def test_dns_create_zone_invalid_replication_scope(write_mcp):
    result = write_mcp.tools["dns_create_zone"](zone_name="new.corp.local", replication_scope="Bogus", dry_run=True)
    assert result["errors"][0]["code"] == "Unsupported"


def test_dns_set_forwarders_dry_run(write_mcp):
    result = write_mcp.tools["dns_set_forwarders"](ip_addresses=["8.8.8.8", "1.1.1.1"], dry_run=True)
    assert result["data"]["parameters"]["IPAddress"] == ["8.8.8.8", "1.1.1.1"]


def test_dns_set_conditional_forwarder_dry_run(write_mcp):
    result = write_mcp.tools["dns_set_conditional_forwarder"](
        zone_name="partner.example.com", master_servers=["10.1.1.1"], dry_run=True,
    )
    assert result["data"]["cmdlet"] == "Add-DnsServerConditionalForwarderZone"


def test_dns_set_scavenging_server_scope(write_mcp):
    result = write_mcp.tools["dns_set_scavenging"](scope="server", dry_run=True)
    assert result["data"]["cmdlet"] == "Set-DnsServerScavenging"
    # 168 hours must render as 7 days, not "168:00:00" (which .NET TimeSpan
    # parses as 168 DAYS, not 168 hours).
    assert result["data"]["parameters"]["NoRefreshInterval"] == "7.00:00:00"
    assert result["data"]["parameters"]["RefreshInterval"] == "7.00:00:00"


def test_timespan_helper():
    assert dns_domain._timespan(168) == "7.00:00:00"
    assert dns_domain._timespan(23, 30, 15) == "0.23:30:15"


def test_dns_set_scavenging_zone_scope_requires_zone_name(write_mcp):
    result = write_mcp.tools["dns_set_scavenging"](scope="zone", zone_name="", dry_run=True)
    assert result["errors"][0]["code"] == "Unsupported"

    result = write_mcp.tools["dns_set_scavenging"](scope="zone", zone_name="corp.local", dry_run=True)
    assert result["data"]["cmdlet"] == "Set-DnsServerZoneAging"


def test_dns_clear_cache_dry_run(write_mcp):
    result = write_mcp.tools["dns_clear_cache"](dry_run=True)
    assert result["data"]["cmdlet"] == "Clear-DnsServerCache"


def test_writes_invisible_when_gate_closed(domain_settings):
    domain_settings(AD_DEFAULT_SERVER="dc01")
    m = FakeMCP()
    dns_domain.register_dns_domain_write_tools(m)
    assert m.tools == {}


# ---------------------------------------------------------------------------
# dns_resolution_path — "how do I get to X"
# ---------------------------------------------------------------------------

_INPUTS = {
    "zones": [
        {"name": "ds.team", "type": "Primary", "forwarders": []},
        {"name": "lab.ds.team", "type": "Primary", "forwarders": []},
        {"name": "partner.example.com", "type": "Forwarder", "forwarders": ["10.9.9.1", "10.9.9.2"]},
        {"name": "stub.example.net", "type": "Stub", "forwarders": ["10.8.8.1"]},
    ],
    "serverForwarders": ["8.8.8.8"],
    "useRootHintsIfNoForwarder": True,
    "recursionEnabled": True,
    "rootHintCount": 13,
}


def test_authoritative_zone_wins_and_longest_suffix_matches():
    r = dns_domain._resolution_path("host.lab.ds.team", _INPUTS)
    assert r["authoritative"] is True
    assert r["matchedZone"] == "lab.ds.team"      # not the shorter ds.team
    assert r["path"][0]["step"] == "authoritative-zone"


def test_conditional_forwarder_is_reported_with_targets():
    r = dns_domain._resolution_path("app.partner.example.com", _INPUTS)
    assert r["resolvedBy"] == "conditional forwarder"
    assert r["forwardedTo"] == ["10.9.9.1", "10.9.9.2"]
    assert r["authoritative"] is False


def test_stub_zone_beats_server_forwarders():
    r = dns_domain._resolution_path("x.stub.example.net", _INPUTS)
    assert r["resolvedBy"] == "stub zone"


def test_unmatched_name_uses_server_forwarders_then_root_hints():
    r = dns_domain._resolution_path("www.microsoft.com", _INPUTS)
    assert r["resolvedBy"] == "server forwarders"
    assert [s["step"] for s in r["path"]] == ["server-forwarder", "root-hints-fallback"]


def test_no_forwarders_falls_back_to_root_hints():
    inputs = dict(_INPUTS, serverForwarders=[])
    r = dns_domain._resolution_path("www.microsoft.com", inputs)
    assert r["resolvedBy"] == "root hints"


def test_recursion_disabled_refuses():
    inputs = dict(_INPUTS, recursionEnabled=False)
    r = dns_domain._resolution_path("www.microsoft.com", inputs)
    assert r["resolvedBy"] == "nothing (refused)"
    assert r["path"][0]["step"] == "refused"


def test_trailing_dot_and_case_are_normalized():
    r = dns_domain._resolution_path("HOST.DS.TEAM.", _INPUTS)
    assert r["matchedZone"] == "ds.team"


def test_single_forwarder_is_not_iterated_as_characters():
    """Live regression: ConvertTo-Json collapses a one-element collection to a
    scalar, so one forwarder rendered as "1, 0, ., 2, ." instead of 10.2.192.2."""
    inputs = dict(_INPUTS, serverForwarders="10.2.192.2")
    r = dns_domain._resolution_path("www.microsoft.com", inputs)
    assert r["forwardedTo"] == ["10.2.192.2"]
    assert "10.2.192.2" in r["path"][0]["detail"]


def test_single_conditional_forwarder_target_is_normalized():
    inputs = dict(_INPUTS, zones=[{"name": "partner.example.com", "type": "Forwarder",
                                   "forwarders": "10.9.9.1"}])
    r = dns_domain._resolution_path("app.partner.example.com", inputs)
    assert r["forwardedTo"] == ["10.9.9.1"]


def test_dns_root_hints_projects_instead_of_shipping_cim_trees(mcp, monkeypatch):
    """Measured on the lab DC: 13 root hints were 36,056 bytes (~9,014 tokens)
    because run_cmdlet only strips Cim* at the TOP level and NameServer/IPAddress
    are themselves CIM objects. Projected server-side -> 1,023 bytes."""
    fake = [{"nameServer": "a.root-servers.net.", "addresses": ["198.41.0.4", "2001:503:ba3e::2:30"]}]
    monkeypatch.setattr(dns_domain, "run_script", lambda s, n: fake)
    r = mcp.tools["dns_root_hints"]()
    assert r["data"] == fake
    assert r["total"] == 1
    assert "CimClass" not in json.dumps(r)


def test_dns_list_zones_zone_type_replaces_the_two_merged_tools(mcp, monkeypatch):
    """dns_stub_zones and dns_list_conditional_forwarders were dns_list_zones with
    one hardcoded ZoneType. Merged behind zone_type.

    Filtering stays in Python on purpose: verified on the lab DC (Server 2022)
    that Get-DnsServerZone has NO -Type parameter, contrary to the audit proposal.
    """
    zones = [
        {"ZoneName": "corp.local", "ZoneType": "Primary"},
        {"ZoneName": "partner.example", "ZoneType": "Forwarder"},
        {"ZoneName": "stub.example", "ZoneType": "Stub"},
    ]
    monkeypatch.setattr(dns_domain, "run_cmdlet", lambda s, c, p=None, **kw: zones)

    assert len(mcp.tools["dns_list_zones"]()["data"]) == 3
    assert [z["ZoneName"] for z in mcp.tools["dns_list_zones"](zone_type="Stub")["data"]] \
        == ["stub.example"]
    assert [z["ZoneName"] for z in mcp.tools["dns_list_zones"](zone_type="Forwarder")["data"]] \
        == ["partner.example"]
    # an empty result for a type is an answer, not an error
    assert mcp.tools["dns_list_zones"](zone_type="Secondary")["data"] == []
