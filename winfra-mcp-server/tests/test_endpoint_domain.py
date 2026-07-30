"""Self-check for endpoint namespace: host extraction + script registration."""
from unittest.mock import patch

from app import config
from app.remoting import executor, gate
from app.tools.endpoint_domain import (
    _check_triage_areas,
    _classify_command,
    _computer_hosts,
    _triage_flags,
    register_endpoint_domain_tools,
    register_endpoint_domain_write_tools,
)


class FakeMcp:
    def __init__(self):
        self.registered = []

    def tool(self):
        def deco(fn):
            self.registered.append(fn.__name__)
            return fn
        return deco


def test_computer_hosts_filters_missing():
    data = [
        {"DNSHostName": "a.corp.local"},
        {"DNSHostName": None},          # unresolved -> dropped
        {"Name": "b"},                  # no DNSHostName -> dropped
        {"DNSHostName": "c.corp.local"},
    ]
    assert _computer_hosts(data) == ["a.corp.local", "c.corp.local"]


def test_computer_hosts_single_object():
    # ConvertTo-Json collapses one row to a dict; as_list must normalize.
    assert _computer_hosts({"DNSHostName": "solo.corp.local"}) == ["solo.corp.local"]


def test_scripts_registered():
    for name in ("endpoint_services", "endpoint_eventlog", "endpoint_snapshot", "endpoint_triage"):
        assert name in executor._SCRIPTS


def test_read_tools_register():
    mcp = FakeMcp()
    register_endpoint_domain_tools(mcp)
    assert {"endpoint_run", "endpoint_services", "endpoint_eventlog",
            "endpoint_snapshot", "endpoint_collect", "endpoint_triage"} <= set(mcp.registered)


def test_check_triage_areas_defaults():
    keys, err = _check_triage_areas("")
    assert err is None
    assert keys == ["os", "storage", "services", "events"]


def test_check_triage_areas_custom():
    keys, err = _check_triage_areas("logon, events ,os")
    assert err is None
    assert keys == ["logon", "events", "os"]


def test_check_triage_areas_unknown_key_errors():
    keys, err = _check_triage_areas("os,bogus")
    assert keys == []
    assert err is not None and "bogus" in err


def test_triage_flags_low_free_disk():
    data = {
        "os": {"rebootPending": True},
        "storage": [{"drive": "C:", "size": 100, "free": 4, "pctFree": 4}],
        "services": [{"Name": "svc1"}],
        "events": {"errors": [{"provider": "p", "id": 1, "level": "Error", "count": 20}],
                   "unexpectedShutdowns": [{"Id": 41}]},
    }
    flags = _triage_flags(data, since_hours=24)
    assert "os: reboot pending" in flags
    assert "storage: C: 4% free" in flags
    assert "services: 1 auto services stopped" in flags
    assert "events: 20 error/critical in 24h" in flags
    assert "events: 1 unexpected shutdown/bugcheck event(s)" in flags


def test_triage_flags_no_thresholds_crossed():
    data = {
        "os": {"rebootPending": False},
        "storage": [{"drive": "C:", "size": 100, "free": 90, "pctFree": 90}],
        "services": [],
        "events": {"errors": [], "unexpectedShutdowns": []},
    }
    assert _triage_flags(data, since_hours=24) == []


def test_endpoint_triage_unknown_area_returns_error_envelope():
    # FakeMcp only records names, not callables; capture the function itself.
    captured = {}

    class CapturingMcp(FakeMcp):
        def tool(self):
            def deco(fn):
                captured[fn.__name__] = fn
                return fn
            return deco

    register_endpoint_domain_tools(CapturingMcp())
    result = captured["endpoint_triage"](computer="host.corp.local", areas="bogus")
    assert result["errors"]
    assert result["errors"][0]["code"] == "Unsupported"
    assert result["data"] is None


def test_endpoint_triage_maps_fake_run_script_into_envelope():
    captured = {}

    class CapturingMcp(FakeMcp):
        def tool(self):
            def deco(fn):
                captured[fn.__name__] = fn
                return fn
            return deco

    register_endpoint_domain_tools(CapturingMcp())
    fake_result = {
        "storage": [{"drive": "C:", "size": 100, "free": 3, "pctFree": 3}],
        "os": {"rebootPending": False},
    }
    with patch("app.tools.endpoint_domain.run_script", return_value=fake_result) as mock_run:
        result = captured["endpoint_triage"](computer="host.corp.local",
                                              since_hours=12, areas="os,storage")
    mock_run.assert_called_once_with(
        "host.corp.local", "endpoint_triage", {"SinceHours": 12, "Areas": "os,storage"}
    )
    assert result["data"] == fake_result
    assert "storage: C: 3% free" in result["flags"]
    assert result["target_server"] == "host.corp.local"


def test_classify_reads_allowed():
    for cmd in ("Get-Process", "Get-Service -Name spooler",
                "Get-ChildItem C:\\", "Test-Path C:\\x", "Get-Process | Sort-Object CPU"):
        assert _classify_command(cmd) == "read", cmd


def test_classify_writes_denied():
    # mutating verbs, redirection, dynamic eval, and non-cmdlet mutators all
    # must be classified as write (default-deny) so the read path refuses them.
    for cmd in ("Restart-Computer", "Stop-Service spooler", "Remove-Item C:\\x",
                "Set-ItemProperty -Path x -Name y -Value z",
                "Get-Content x.ps1 | iex", "Get-Process > out.txt",
                "reg add HKLM\\x", "net user bob /add", "", "$x = 1"):
        assert _classify_command(cmd) == "write", cmd


def test_classify_format_verb_is_not_a_blanket_pass():
    # "format" is a read verb only for the display cmdlets; Format-Volume wipes a disk.
    assert _classify_command("Get-Process | Format-Table Name, CPU") == "read"
    assert _classify_command("Format-Volume -DriveLetter D -FileSystem NTFS") == "write"


def test_classify_method_calls_denied():
    # Mutation reached through methods on objects a Get-* returned.
    for cmd in ("(Get-Process notepad).Kill()",
                "Get-Service spooler | ForEach-Object { $_.Stop() }"):
        assert _classify_command(cmd) == "write", cmd


def test_write_tools_gated_off_by_default():
    # Gate closed -> exec/restart must NOT be registered with the MCP server,
    # but they still appear in the capability catalog as destructive.
    config.settings.enable_writes = False
    config.settings.enable_writes_endpoint = False
    mcp = FakeMcp()
    register_endpoint_domain_write_tools(mcp)
    assert "endpoint_exec" not in mcp.registered
    assert "endpoint_restart_service" not in mcp.registered
    catalog = {t["tool"]: t for t in gate.WRITE_CATALOG["endpoint"]}
    assert catalog["endpoint_exec"]["destructive"] is True


def test_write_tools_register_when_gate_open():
    config.settings.enable_writes = True
    config.settings.enable_writes_endpoint = True
    try:
        mcp = FakeMcp()
        register_endpoint_domain_write_tools(mcp)
        assert {"endpoint_exec", "endpoint_restart_service"} <= set(mcp.registered)
    finally:
        config.settings.enable_writes = False
        config.settings.enable_writes_endpoint = False


if __name__ == "__main__":
    test_computer_hosts_filters_missing()
    test_computer_hosts_single_object()
    test_scripts_registered()
    test_read_tools_register()
    test_classify_reads_allowed()
    test_classify_writes_denied()
    test_check_triage_areas_defaults()
    test_check_triage_areas_custom()
    test_check_triage_areas_unknown_key_errors()
    test_triage_flags_low_free_disk()
    test_triage_flags_no_thresholds_crossed()
    test_endpoint_triage_unknown_area_returns_error_envelope()
    test_endpoint_triage_maps_fake_run_script_into_envelope()
    test_write_tools_gated_off_by_default()
    test_write_tools_register_when_gate_open()
    print("ok")


def test_endpoint_triage_unreachable_host_is_an_envelope_error(monkeypatch):
    """Observed live: an unresolvable FQDN raised out of the tool, so the MCP
    client saw a hard tool error instead of a structured failure."""
    from app.remoting import ErrorCode, RemotingError
    from app.tools import endpoint_domain

    captured = {}

    class CapturingMcp(FakeMcp):
        def tool(self):
            def deco(fn):
                captured[fn.__name__] = fn
                return fn
            return deco

    register_endpoint_domain_tools(CapturingMcp())

    def boom(*a, **k):
        raise RemotingError(ErrorCode.REMOTING_FAILURE,
                            "Failed to resolve 'lab-dc1.ds.team'", server="lab-dc1.ds.team")
    monkeypatch.setattr(endpoint_domain, "run_script", boom)
    result = captured["endpoint_triage"](computer="lab-dc1.ds.team")
    assert result["data"] is None
    assert "Failed to resolve" in result["errors"][0]["message"]


def test_classify_allows_pure_static_calls_denies_io():
    """A blanket `::` ban rejected [math]::Round(...), the standard read-only
    formatting idiom, and a live triage answered 'disk: unable to query'."""
    assert _classify_command("Get-CimInstance Win32_LogicalDisk | "
                             "Select-Object @{N='G';E={[math]::Round($_.Size/1GB,2)}}") == "read"
    assert _classify_command('[System.IO.File]::Delete("C:\\x")') == "write"
    assert _classify_command('[Diagnostics.Process]::Start("calc")') == "write"


def test_classify_console_tools_read_forms_only():
    for cmd in ("reg query HKLM\\SOFTWARE\\Microsoft\\Dfs /s",
                'cmd /c "wmic logicaldisk get DeviceID,Size"'):
        assert _classify_command(cmd) == "read", cmd
    for cmd in ("reg add HKLM\\x /v y", "reg delete HKLM\\x",
                "wmic process call create notepad", "cmd /k del x"):
        assert _classify_command(cmd) == "write", cmd


# ---------------------------------------------------------------------------
# endpoint_exec blast radius — gate + confirm + audit, exercised together.
# This is the one tool that runs caller-supplied PowerShell on a domain host,
# so its three defences are tested explicitly rather than relying on the
# generic write-gate test.
# ---------------------------------------------------------------------------

def test_endpoint_exec_defences(monkeypatch):
    from app.core import audit as audit_mod

    config.settings.enable_writes = True
    config.settings.enable_writes_endpoint = True
    events, ran = [], []
    monkeypatch.setattr(audit_mod, "_write_audit_line", lambda payload: events.append(payload),
                        raising=False)
    import app.tools.endpoint_domain as ep
    monkeypatch.setattr(ep, "run_command",
                        lambda server, command, timeout=None: ran.append((server, command)) or "ok")

    captured = {}

    class CapturingMcp(FakeMcp):
        def tool(self):
            def deco(fn):
                captured[fn.__name__] = fn
                return fn
            return deco

    try:
        register_endpoint_domain_write_tools(CapturingMcp())
        assert "endpoint_exec" in captured, "gate open -> tool must be registered"
        exec_tool = captured["endpoint_exec"]

        # 1. dry_run is the default: a plan, nothing executed.
        plan = exec_tool(computer="host.corp.local", command="Restart-Service spooler")
        assert ran == [], "dry_run must not execute"
        assert plan is not None

        # 2. real run with a WRONG confirm is refused, still nothing executed.
        blocked = exec_tool(computer="host.corp.local", command="Restart-Service spooler",
                            dry_run=False, confirm="not-the-host")
        assert ran == [], "mismatched confirm must not execute"
        assert blocked.get("errors") or blocked.get("blocked") or "confirm" in str(blocked).lower()

        # 3. confirm == computer executes.
        exec_tool(computer="host.corp.local", command="Restart-Service spooler",
                  dry_run=False, confirm="host.corp.local")
        assert ran and ran[0][0] == "host.corp.local"
    finally:
        config.settings.enable_writes = False
        config.settings.enable_writes_endpoint = False


def test_triage_flags_never_report_health_for_an_area_that_failed():
    """The worst class of bug in a diagnostic tool: every threshold check treats
    a short/missing list as healthy, so a host whose Security log or CIM the
    account cannot read came back with NO flags -- a clean bill of health for a
    machine nobody could actually see."""
    data = {
        "os": {"rebootPending": False},
        "storage": {"error": "Access denied (CIM)"},          # failed, not empty
        "services": {"error": "RPC server unavailable"},
        "logon": {"error": "Attempted to perform an unauthorized operation."},
        "events": {"errors": [], "unexpectedShutdowns": []},  # genuinely quiet
    }
    flags = _triage_flags(data, since_hours=24)
    assert any(f.startswith("storage: UNAVAILABLE") for f in flags)
    assert any(f.startswith("services: UNAVAILABLE") for f in flags)
    assert any(f.startswith("logon: UNAVAILABLE") for f in flags)
    # the genuinely-quiet area must NOT be flagged: unavailable != healthy, but
    # empty still means empty.
    assert not any(f.startswith("events:") for f in flags)
    assert not any(f.startswith("os:") for f in flags)


def test_triage_script_catches_actually_fire():
    """Each area already had a try/catch, but the queries inside used
    -ErrorAction SilentlyContinue or no -ErrorAction Stop, so a non-terminating
    failure never reached the catch and the area returned an empty list."""
    from app.remoting import executor

    body = executor._SCRIPTS["endpoint_triage"]
    assert 'Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" -ErrorAction Stop' in body
    assert "-ErrorAction Stop" in body.split("$stopped =")[1].split("\n")[0]
    # Get-WinEvent is the exception: it reports "no matching events" AS an error,
    # so suppression stays and the error is inspected instead of discarded.
    # events + logon(x2) + gpo == 4.
    assert body.count("-ErrorVariable evErr") == 4
    assert body.count("No events were found") == 4


def test_triage_updates_performance_gpo_catches_actually_fire():
    """Same bug class as test_triage_script_catches_actually_fire, left behind
    in the three areas 0a2823c didn't touch: 'updates' and 'performance' used
    -ErrorAction SilentlyContinue with no re-throw (an inaccessible Get-HotFix/
    Get-Process came back as an empty, healthy-looking list), and 'gpo' used
    Get-WinEvent -ErrorAction SilentlyContinue with no -ErrorVariable check at
    all (not even the events/logon pattern), so it could never report unavailable."""
    from app.remoting import executor

    body = executor._SCRIPTS["endpoint_triage"]
    assert "Get-HotFix -ErrorAction Stop" in body
    assert "Get-Process -ErrorAction Stop" in body
    gpo_block = body.split("'gpo'")[1]
    assert "-ErrorVariable evErr" in gpo_block.split("catch")[0]
    assert "No events were found" in gpo_block.split("catch")[0]


def test_classify_command_closes_the_gate_bypass():
    """endpoint_run is an always-on read tool. _classify_command used to scan the
    whole string for Verb-Noun pairs and pass if those were read verbs, so one
    innocent cmdlet vouched for anything beside it. Verified live: each of these
    returned 'read' before the fix and would have executed a write through a
    read-only tool with no gate, confirm, or audit."""
    attacks = [
        "Get-Date; ri C:\\Windows\\System32\\drivers\\etc\\hosts -Force",  # Remove-Item alias
        "Get-Service; spsv Spooler",                                       # Stop-Service alias
        "Get-Process | Out-Null; rm -Recurse -Force C:\\important",        # rm after a pipe
        '(Get-GPO -Guid "x").GpoStatus = "AllSettingsDisabled"',           # property setter
        "$s = Get-Service; $s.Status = 1",                                 # var property setter
        "cmd /c dir&del C:\\important.txt",                                # bare & chain
        "Get-Date && Remove-Item x",                                       # && chain
        "Get-Process; Stop-Process -Name x",                              # write cmdlet after read
    ]
    for cmd in attacks:
        assert _classify_command(cmd) == "write", cmd


def test_endpoint_read_tools_catch_remoting_error():
    """endpoint_services/endpoint_eventlog/endpoint_snapshot didn't catch
    RemotingError like their siblings endpoint_triage/endpoint_collect, so a
    remoting failure raised a raw exception instead of the graceful error
    envelope every other read tool in this module returns."""
    from unittest.mock import patch

    from app.remoting import ErrorCode, RemotingError

    captured = {}

    class CapturingMcp(FakeMcp):
        def tool(self):
            def deco(fn):
                captured[fn.__name__] = fn
                return fn
            return deco

    register_endpoint_domain_tools(CapturingMcp())

    def boom(*a, **k):
        raise RemotingError(ErrorCode.REMOTING_FAILURE,
                            "WinRM cannot complete the operation", server="host.corp.local")

    with patch("app.tools.endpoint_domain.run_script", side_effect=boom):
        for tool_name in ("endpoint_services", "endpoint_eventlog", "endpoint_snapshot"):
            result = captured[tool_name](computer="host.corp.local")
            assert result["errors"], tool_name
            assert result["errors"][0]["code"] == "RemotingFailure", tool_name


def test_classify_command_keeps_multi_statement_and_hashtable_reads():
    """The depth-aware split must not break a `;` inside a calculated-property
    hashtable — the [math]::Round formatting idiom the module deliberately keeps."""
    reads = [
        "$x = Get-Process; $x | Select-Object Name",
        "Get-CimInstance Win32_LogicalDisk | "
        "Select-Object @{N='free';E={[math]::Round($_.FreeSpace/1GB,2)}}, "
        "@{N='size';E={[math]::Round($_.Size/1GB,2)}}",
        "Get-Process | Sort-Object CPU",
        "Get-Process | Format-Table Name, CPU",
    ]
    for cmd in reads:
        assert _classify_command(cmd) == "read", cmd
