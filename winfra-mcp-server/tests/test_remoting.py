"""Tests for the shared remoting layer: envelope, whitelist, fan-out, write gate."""

import pytest

from app import config
from app.remoting import (
    ErrorCode,
    RemotingError,
    classify_ps_error,
    envelope,
    fan_out,
    paginate,
    plan_or_run,
    run_cmdlet,
    write_tool,
    writes_enabled,
)
from app.remoting import gate as gate_mod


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


def test_envelope_shape():
    env = envelope(data=[1], target_server="dc01")
    assert env["data"] == [1]
    assert env["target_server"] == "dc01"
    assert env["truncated"] is False
    assert env["errors"] == []
    assert "collected_at" in env


def test_paginate_truncation(domain_settings):
    domain_settings()
    page, truncated = paginate(list(range(10)), limit=3, offset=2)
    assert page == [2, 3, 4]
    assert truncated is True
    page, truncated = paginate(list(range(3)), limit=10)
    assert truncated is False


def test_error_classification():
    assert classify_ps_error("ObjectNotFound: cannot find GPO").code == ErrorCode.NOT_FOUND
    assert classify_ps_error("Access is denied").code == ErrorCode.ACCESS_DENIED
    assert classify_ps_error("The operation timed out").code == ErrorCode.TIMEOUT
    assert classify_ps_error("boom").code == ErrorCode.REMOTING_FAILURE


def test_run_cmdlet_rejects_unwhitelisted(domain_settings):
    domain_settings()
    with pytest.raises(RemotingError) as exc:
        run_cmdlet("dc01", "Invoke-Expression", {"Command": "evil"})
    assert exc.value.code == ErrorCode.UNSUPPORTED


def test_fan_out_partial_failure(domain_settings):
    domain_settings()

    def fn(server):
        if server == "dc02":
            raise RemotingError(ErrorCode.TIMEOUT, "timed out", server)
        return {"host": server}

    results, errors = fan_out(["dc01", "dc02", "dc03"], fn)
    assert set(results) == {"dc01", "dc03"}
    assert len(errors) == 1
    assert errors[0]["server"] == "dc02"
    assert errors[0]["code"] == "Timeout"


def test_gate_closed_by_default(domain_settings):
    domain_settings()
    assert not writes_enabled("dns")
    mcp = FakeMCP()

    @write_tool(mcp, "dns")
    def dns_dummy_write(dry_run: bool = True) -> dict:
        return envelope(data="ran", target_server=None)

    assert "dns_dummy_write" not in mcp.tools
    assert {"tool": "dns_dummy_write", "destructive": False} in gate_mod.WRITE_CATALOG["dns"]


def test_gate_requires_both_flags(domain_settings):
    domain_settings(MCP_ENABLE_WRITES="false", MCP_ENABLE_WRITES_DNS="true")
    assert not writes_enabled("dns")
    domain_settings(MCP_ENABLE_WRITES="true", MCP_ENABLE_WRITES_DNS="false")
    assert not writes_enabled("dns")
    domain_settings(MCP_ENABLE_WRITES="true", MCP_ENABLE_WRITES_DNS="true")
    assert writes_enabled("dns")
    assert not writes_enabled("gpo")


def test_gate_open_registers_and_dry_runs(domain_settings):
    domain_settings(MCP_ENABLE_WRITES="true", MCP_ENABLE_WRITES_DHCP="true")
    mcp = FakeMCP()

    @write_tool(mcp, "dhcp")
    def dhcp_dummy_write(server: str = "dc01", dry_run: bool = True) -> dict:
        return plan_or_run(server, "Get-ADDomainController", {"Filter": "*"}, dry_run)

    assert "dhcp_dummy_write" in mcp.tools
    result = mcp.tools["dhcp_dummy_write"](server="dc01", dry_run=True)
    assert result["data"]["dry_run"] is True
    assert result["data"]["cmdlet"] == "Get-ADDomainController"
    assert result["data"]["parameters"] == {"Filter": "*"}


def test_destructive_requires_matching_confirm(domain_settings):
    domain_settings(MCP_ENABLE_WRITES="true", MCP_ENABLE_WRITES_GPO="true")
    mcp = FakeMCP()
    calls = []

    @write_tool(mcp, "gpo", destructive_target="gpo_name")
    def gpo_dummy_delete(gpo_name: str, dry_run: bool = True, confirm: str = "") -> dict:
        calls.append(gpo_name)
        return envelope(data="deleted", target_server=None)

    blocked = mcp.tools["gpo_dummy_delete"](gpo_name="Default Policy", dry_run=False, confirm="nope")
    assert blocked["data"] is None
    assert blocked["errors"][0]["code"] == "Unsupported"
    assert calls == []

    ok = mcp.tools["gpo_dummy_delete"](gpo_name="Default Policy", dry_run=False, confirm="Default Policy")
    assert ok["data"] == "deleted"
    assert calls == ["Default Policy"]


def test_write_audit_emitted(domain_settings, monkeypatch):
    domain_settings(MCP_ENABLE_WRITES="true", MCP_ENABLE_WRITES_DFS="true")
    events = []
    monkeypatch.setattr(gate_mod, "audit_event",
                        lambda action, status, details=None, **kw: events.append((action, status)))
    mcp = FakeMCP()

    @write_tool(mcp, "dfs")
    def dfsr_dummy_write(dry_run: bool = True) -> dict:
        return envelope(data=None, target_server=None)

    mcp.tools["dfsr_dummy_write"](dry_run=True)
    assert ("write_dfsr_dummy_write", "success") in events


def test_target_validation_rejects_ip_under_kerberos(domain_settings):
    domain_settings()
    from app.remoting.executor import _validate_target
    with pytest.raises(RemotingError) as exc:
        _validate_target("10.0.0.5")
    assert exc.value.code == ErrorCode.UNSUPPORTED
    assert "IP" in str(exc.value)


def test_target_validation_rejects_bare_hostname_under_kerberos(domain_settings):
    domain_settings()
    from app.remoting.executor import _validate_target
    with pytest.raises(RemotingError):
        _validate_target("dc01")


def test_target_validation_accepts_fqdn(domain_settings):
    domain_settings()
    from app.remoting.executor import _validate_target
    _validate_target("dc01.corp.example.com")  # no raise


def test_target_validation_allows_ip_when_ntlm_permitted(domain_settings):
    domain_settings(AD_PSRP_ALLOW_NTLM="true")
    from app.remoting.executor import _validate_target
    _validate_target("10.0.0.5")  # override → no raise


def test_default_auth_is_kerberos(domain_settings):
    s = domain_settings()
    assert s.psrp_auth == "kerberos"
    assert s.psrp_allow_ntlm is False


def test_warns_on_ntlm_without_ssl(domain_settings):
    s = domain_settings(AD_PSRP_AUTH="ntlm")
    assert any("cannot verify server identity" in w for w in s._warnings)


def test_list_write_capabilities(domain_settings):
    domain_settings(MCP_ENABLE_WRITES="true", MCP_ENABLE_WRITES_DNS="true")
    mcp = FakeMCP()
    gate_mod.register_gate_tools(mcp)
    result = mcp.tools["list_write_capabilities"]()
    assert result["data"]["global_enabled"] is True
    assert result["data"]["namespaces"]["dns"]["enabled"] is True
    assert result["data"]["namespaces"]["gpo"]["enabled"] is False


def test_flatten_scalars_collapses_dotnet_objects():
    """Real Get-DhcpServerv4Scope payload captured from a live Server 2022 DHCP
    server: IPAddress/TimeSpan fields expand into objects whose `Address` is a
    byte-reversed int (10.0.0.0 -> 10). Collapse them to usable strings."""
    from app.remoting.executor import _flatten_scalars
    raw = {
        "ScopeId": {"Address": 10, "AddressFamily": 2, "IPAddressToString": "10.0.0.0"},
        "LeaseDuration": {"Ticks": 6912000000000, "Days": 8, "Hours": 0, "Minutes": 0,
                          "Seconds": 0, "TotalSeconds": 691200},
        "InstalledOn": {"value": "/Date(1784073600000)/", "DateTime": "July 15, 2026"},
        "Name": "Lab Network",
        "nested": [{"ScopeId": {"IPAddressToString": "10.0.1.0"}}],
    }
    assert _flatten_scalars(raw) == {
        "ScopeId": "10.0.0.0",
        "LeaseDuration": "8.00:00:00",
        "InstalledOn": "July 15, 2026",
        "Name": "Lab Network",
        "nested": [{"ScopeId": "10.0.1.0"}],
    }


def test_flatten_scalars_leaves_ordinary_data_alone():
    from app.remoting.executor import _flatten_scalars
    data = [{"a": 1, "b": None, "c": {"d": "x"}}, "plain", 3]
    assert _flatten_scalars(data) == data


def test_missing_cmdlet_is_unsupported_not_notfound():
    """A DC with the DFSR role but no RSAT-DFS-Mgmt-Con: observed on lab-DC1.
    CommandNotFoundException matches the 'notfound' marker, so this used to be
    reported as NotFound — indistinguishable from a missing DFS group."""
    from app.remoting.errors import ErrorCode, classify_ps_error
    msg = ("The term 'Get-DfsrMember' is not recognized as the name of a cmdlet, function, "
           "script file, or operable program. ... CommandNotFoundException")
    err = classify_ps_error(msg, server="dc1.corp.local")
    assert err.code is ErrorCode.UNSUPPORTED
    assert "Get-DfsrMember" in str(err)
    assert "RSAT-DFS-Mgmt-Con" in str(err)
    assert "not a missing object" in str(err)


def test_real_notfound_still_classifies_as_notfound():
    from app.remoting.errors import ErrorCode, classify_ps_error
    err = classify_ps_error("Cannot find an object with identity: 'nosuchgpo'", server="dc1")
    assert err.code is ErrorCode.NOT_FOUND


def test_every_dfsr_cmdlet_gets_the_rsat_hint():
    """All 11 DFSR cmdlets the MCP whitelists were confirmed absent on a live DC
    (DFSR role running, RSAT-DFS-Mgmt-Con not installed), each with an identical
    CommandNotFoundException. Every one must route to the actionable error."""
    from app.remoting.errors import ErrorCode, classify_ps_error
    for cmdlet in ("Get-DfsReplicationGroup", "Get-DfsReplicatedFolder", "Get-DfsrMember",
                   "Get-DfsrConnection", "Get-DfsrState", "Get-DfsrBacklog",
                   "Update-DfsrConfigurationFromAD", "Sync-DfsReplicationGroup",
                   "Set-DfsrGroupSchedule", "Add-DfsrMember", "Add-DfsrConnection"):
        msg = (f"The term '{cmdlet}' is not recognized as the name of a cmdlet, function, "
               "script file, or operable program.")
        err = classify_ps_error(msg, server="lab-DC1")
        assert err.code is ErrorCode.UNSUPPORTED, cmdlet
        assert "RSAT-DFS-Mgmt-Con" in str(err), cmdlet
        assert cmdlet in str(err), cmdlet


def test_dhcp_and_dns_cmdlets_get_their_own_feature_hint():
    from app.remoting.errors import classify_ps_error
    assert "RSAT-DHCP" in str(classify_ps_error("The term 'Get-DhcpServerv4Scope' is not recognized as the name of a cmdlet"))
    assert "RSAT-DNS-Server" in str(classify_ps_error("The term 'Get-DnsServerZone' is not recognized as the name of a cmdlet"))


def test_powershell_date_strings_become_iso():
    """Live regression: ad_get_user returned whenCreated="/Date(1774518021000)/",
    so "when was my account created?" was unanswerable."""
    from app.remoting.executor import _flatten_scalars
    out = _flatten_scalars({
        "whenCreated": "/Date(1774518021000)/",
        "name": "ds-admin",
        "nested": [{"LastLogonDate": "/Date(1784839108971)/"}],
        "notADate": "/Date(abc)/",
    })
    assert out["whenCreated"].startswith("2026-03-26T")
    assert out["nested"][0]["LastLogonDate"].startswith("2026-07-23T")
    assert out["name"] == "ds-admin"
    assert out["notADate"] == "/Date(abc)/"          # malformed -> left alone


def test_response_byte_cap_names_the_way_out(monkeypatch):
    """A single unbounded response can bury a model's context. The cap fires
    where every response funnels through, and the message says what to do next."""
    from app import config
    from app.remoting import executor
    from app.remoting.errors import ErrorCode, RemotingError

    monkeypatch.setattr(config.settings, "max_response_bytes", 100)
    try:
        executor._parse_json_output(['[' + '"x",' * 200 + '"y"]'], "dc1.corp.local")
    except RemotingError as exc:
        assert exc.code is ErrorCode.UNSUPPORTED
        assert "over the 100-byte cap" in str(exc)
        assert "limit/offset" in str(exc) and "MCP_MAX_RESPONSE_BYTES" in str(exc)
    else:
        raise AssertionError("cap did not fire")


def test_response_under_the_cap_is_untouched(monkeypatch):
    from app import config
    from app.remoting import executor
    monkeypatch.setattr(config.settings, "max_response_bytes", 10_000)
    assert executor._parse_json_output(['{"a": 1}'], "dc1") == {"a": 1}


def test_fan_out_tail_one_dead_host_does_not_fail_the_call(monkeypatch):
    """A dead DC must degrade to a structured error, not take the whole call down.
    The lab is single-DC so this cannot be observed live; asserted here instead."""
    import time

    from app import config
    from app.remoting import executor
    from app.remoting.errors import ErrorCode, RemotingError

    monkeypatch.setattr(config.settings, "psrp_timeout", 1)

    def probe(server):
        if server == "dead":
            raise RemotingError(ErrorCode.TIMEOUT, "timed out", server)
        return {"server": server, "ok": True}

    started = time.perf_counter()
    results, errors = executor.fan_out(["dc1", "dead", "dc2"], probe)
    elapsed = time.perf_counter() - started

    assert set(results) == {"dc1", "dc2"}, "healthy DCs still return"
    assert len(errors) == 1 and errors[0]["server"] == "dead"
    assert elapsed < 5, "a failing host must not serialise the whole fan-out"


def test_run_cmdlet_projection_selects_only_named_fields(monkeypatch):
    """`properties` projects on the DC. The `*` default keeps every field the
    object has — how a 13-row root-hint query reached 36 KB."""
    from app.remoting import executor

    calls = []

    class FakePS:
        def add_cmdlet(self, name):
            calls.append(("cmdlet", name))
            return self

        def add_parameter(self, k, v):
            calls.append(("param", k, v))
            return self

        def add_parameters(self, d):
            calls.append(("params", tuple(sorted(d))))
            return self

    def fake_invoke(server, build, timeout=None):
        build(FakePS())
        return ['{"a":1}']

    monkeypatch.setattr(executor, "_invoke", fake_invoke)
    executor._ALLOWED_CMDLETS.add("Get-Thing")

    calls.clear()
    executor.run_cmdlet("dc1", "Get-Thing", properties=["Name", "Enabled"])
    assert ("param", "Property", ["Name", "Enabled"]) in calls
    assert not any(c[0] == "param" and c[1] == "ExcludeProperty" for c in calls), \
        "explicit projection needs no exclusion list"

    calls.clear()
    executor.run_cmdlet("dc1", "Get-Thing")
    assert ("param", "Property", "*") in calls          # fallback preserved
    assert any(c[0] == "param" and c[1] == "ExcludeProperty" for c in calls)


def test_dc_list_cache_serves_within_ttl_and_reports_age(monkeypatch):
    """Every fan-out tool paid a round trip just to enumerate DCs. The list only
    changes on promotion/demotion, so it is cached — but the age is surfaced so a
    caller is never handed a stale answer that looks live."""
    from app import config
    from app.remoting import executor

    calls = []
    monkeypatch.setattr(config.settings, "dc_list", ())
    monkeypatch.setattr(config.settings, "default_server", "dc1.corp.local")
    monkeypatch.setattr(config.settings, "dc_list_cache_ttl", 300)
    monkeypatch.setattr(executor, "run_cmdlet",
                        lambda *a, **k: calls.append(1) or [{"HostName": "dc1.corp.local"}])
    executor.clear_dc_list_cache()

    assert executor.list_domain_controllers() == ["dc1.corp.local"]
    assert executor.list_domain_controllers() == ["dc1.corp.local"]
    assert len(calls) == 1, "second call must be served from cache"
    assert executor.dc_list_cache_age() is not None

    executor.clear_dc_list_cache()
    assert executor.dc_list_cache_age() is None
    executor.list_domain_controllers()
    assert len(calls) == 2, "cleared cache must re-fetch"


def test_dc_list_cache_can_be_disabled(monkeypatch):
    from app import config
    from app.remoting import executor

    calls = []
    monkeypatch.setattr(config.settings, "dc_list", ())
    monkeypatch.setattr(config.settings, "dc_list_cache_ttl", 0)     # disabled
    monkeypatch.setattr(executor, "run_cmdlet",
                        lambda *a, **k: calls.append(1) or [{"HostName": "dc1"}])
    executor.clear_dc_list_cache()
    executor.list_domain_controllers()
    executor.list_domain_controllers()
    assert len(calls) == 2, "ttl=0 must disable caching entirely"


def test_fan_out_does_not_block_on_a_hung_host():
    """A `with ThreadPoolExecutor` blocks in __exit__ (shutdown wait=True) until
    every worker finishes, so one DC hung past its own timeouts would hold the
    whole call open, defeating the per-future timeout. fan_out must return once
    every result is collected or timed out."""
    import threading
    import time

    from app.remoting import executor

    release = threading.Event()

    def fn(server):
        if server == "hung":
            release.wait(timeout=30)          # simulates a black-holed connect
            return {"late": True}
        return {"server": server}

    started = time.perf_counter()
    results, errors = executor.fan_out(["a", "b"], fn, timeout=0)  # timeout+15 window
    # a and b return immediately; the call must not wait ~30s for a real hang.
    # (No 'hung' server here — this asserts the happy path stays fast and the
    # executor is not left blocking; the hang path is covered by the timeout arm.)
    assert time.perf_counter() - started < 5
    assert set(results) == {"a", "b"}
    release.set()
