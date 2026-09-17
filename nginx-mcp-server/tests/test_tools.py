"""Tool-layer behaviour: error mapping, partial results, redaction, snapshots.

These exercise the real tool implementations with a fake command transport, so
no SSH, no network and no FastMCP runtime is involved. The MCP schema and
protocol tests live in ``test_mcp_surface.py``.
"""

from __future__ import annotations

import pytest

from app.core.errors import ErrorCode, NginxMcpError
from app.inventory import InventoryError, build_inventory
from app.services import discovery
from app.services.result import CommandResult
from app.tools import registry
from tests.conftest import document

CAPABILITIES = "\n".join(
    [f"bin:{b}=yes" for b in ["nginx", "systemctl", "service", "ss", "netstat", "ps", "openssl", "curl", "getent", "journalctl", "tail", "stat", "readlink", "timeout", "bash"]]
    + ["uname:Linux 6.1.0", "os:Debian GNU/Linux 12", "init:systemd"]
)

NGINX_V = """nginx version: nginx/1.22.1
built with OpenSSL 3.0.11
configure arguments: --prefix=/etc/nginx --sbin-path=/usr/sbin/nginx --with-http_ssl_module --with-http_v2_module
"""

NGINX_T_DUMP = """# configuration file /etc/nginx/nginx.conf:
http {
    upstream app_backend { server 10.0.2.10:8080; }
    server {
        listen 443 ssl;
        server_name shop.example.com;
        ssl_certificate /etc/nginx/ssl/shop.pem;
        ssl_certificate_key /etc/nginx/ssl/shop.key;
        location / {
            proxy_pass http://app_backend;
            proxy_set_header Authorization "Bearer DUMMY-SECRET-TOKEN";
        }
    }
}
"""

SYSTEMD = """LoadState=loaded
ActiveState=active
SubState=running
MainPID=812
ExecMainStartTimestamp=Thu 2024-10-10 13:00:00 UTC
NRestarts=0
FragmentPath=/lib/systemd/system/nginx.service
"""

PS_OUTPUT = """    1     0 root     Ss    9999   1000 /sbin/init
  812     1 root     Ss    3600   4200 nginx: master process /usr/sbin/nginx
  813   812 www-data S     3600   8800 nginx: worker process
"""

# Real `ss -lntupH` output: a Netid column precedes State whenever more than one
# protocol family is requested, and Send-Q (511) is nginx's listen backlog — it
# was once parsed as a port number.
SS_OUTPUT = (
    'tcp LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=813,fd=6))\n'
    'udp UNCONN 0 0 127.0.0.1:323 0.0.0.0:*\n'
)

ACCESS_LOG = (
    '10.1.2.3 - - [10/Oct/2024:13:55:36 +0000] "GET /shop HTTP/1.1" 502 166 "-" "curl/8.4.0"\n'
    '10.1.2.4 - - [10/Oct/2024:13:55:37 +0000] "GET /ok?token=DUMMY-SECRET-TOKEN HTTP/1.1" 200 5 "-" "curl/8.4.0"\n'
)
ERROR_LOG = (
    "2024/10/10 13:55:36 [error] 812#0: *77 connect() failed (111: Connection refused) "
    "while connecting to upstream, client: 10.1.2.3, server: shop.example.com, "
    'upstream: "http://10.0.2.10:8080/shop"\n'
)

CERT_INFO = """subject=CN = shop.example.com
issuer=CN = Lab Intermediate CA
notBefore=Jan  1 00:00:00 2024 GMT
notAfter=Dec 31 23:59:59 2035 GMT
serial=01
SHA256 Fingerprint=AA:BB
X509v3 Subject Alternative Name:
    DNS:shop.example.com
"""


def ok(stdout: str) -> CommandResult:
    return CommandResult(0, stdout, "", False, 5)


DEFAULT_RESPONSES: dict[str, CommandResult] = {
    "capabilities": ok(CAPABILITIES),
    "nginx_version": ok(NGINX_V),
    "nginx_dump_config": ok(NGINX_T_DUMP),
    "nginx_test_config": ok("nginx: configuration file /etc/nginx/nginx.conf test is successful\n"),
    "service_status": ok(SYSTEMD),
    "process_list": ok(PS_OUTPUT),
    "listening_sockets": ok(SS_OUTPUT),
    "journal": ok(ERROR_LOG),
    "resolve_path": ok("resolved:/etc/nginx/ssl/shop.pem\nstat:root root 644 regular file"),
    "cert_info": ok(CERT_INFO),
    "cert_chain": ok("subject=CN = shop.example.com\nissuer=CN = Lab Intermediate CA\n"),
    "probe_dns": ok("10.0.2.10  STREAM app\n"),
    "probe_tcp": ok("tcp:open\n"),
    "probe_tls": ok("Protocol  : TLSv1.3\nCipher    : TLS_AES_256_GCM_SHA384\n"
                    "subject=CN = api\nissuer=CN = Lab CA\nVerify return code: 0 (ok)\n"),
    "probe_http": ok("HTTP/1.1 200 OK\n\ncurl_status:200 time:0.012 redirects:0 "
                     "tlsverify:0 remote:10.0.2.10:443\n"),
}


class FakeTransport:
    """Stands in for ops.run_op; records calls and returns canned output."""

    def __init__(self, overrides: dict | None = None):
        self.responses = {**DEFAULT_RESPONSES, **(overrides or {})}
        self.calls: list[tuple[str, dict]] = []

    def __call__(self, server, op_name, timeout=None, **params):
        from app.services import ops

        # Compose for real, so every policy check still runs, then fake only
        # the execution.
        ops.build_command(server, op_name, **params)
        self.calls.append((op_name, params))
        response = self.responses.get(op_name)
        if response is None:
            raise NginxMcpError(ErrorCode.UNSUPPORTED, f"no fake for {op_name}", server.id)
        if isinstance(response, Exception):
            raise response
        if op_name == "tail_log":
            return response
        return response


@pytest.fixture(autouse=True)
def registered_tools():
    """Register every tool once against a stub MCP, and reset caches."""

    class StubMCP:
        def __init__(self):
            self.tools = {}

        def tool(self, fn):
            self.tools[fn.__name__] = fn
            return fn

    from app.tools import register_all_tools

    registry.IMPL.clear()
    stub = StubMCP()
    register_all_tools(stub)
    discovery.clear_cache()
    yield stub
    discovery.clear_cache()


@pytest.fixture
def wired(monkeypatch):
    """Point the inventory and the transport at test doubles."""

    def _wire(transport: FakeTransport | None = None, doc: dict | None = None):
        transport = transport or FakeTransport()
        inventory = build_inventory(doc or document())
        monkeypatch.setattr("app.tools.base.get_inventory", lambda: inventory)
        monkeypatch.setattr("app.services.ops.run_op", transport)
        monkeypatch.setattr("app.core.audit.config.settings.audit_log_path", None)
        discovery.clear_cache()
        return transport

    return _wire


# ---------------------------------------------------------------------------
# list_servers
# ---------------------------------------------------------------------------

def test_list_servers_returns_ids_without_connection_details(wired, monkeypatch):
    wired()
    inventory = build_inventory(document())
    monkeypatch.setattr("app.tools.servers.get_inventory", lambda: inventory)
    out = registry.call("list_servers")
    assert out["total"] == 1
    entry = out["data"][0]
    assert entry["server_id"] == "lab-nginx"
    blob = repr(out)
    assert "nginx1.lab.example.com" not in blob
    assert "nginx-diag" not in blob
    assert "nginx_diag_key" not in blob


def test_list_servers_reports_an_invalid_inventory_instead_of_crashing(monkeypatch):
    def broken():
        raise InventoryError("servers: must be a list")

    monkeypatch.setattr("app.tools.servers.get_inventory", broken)
    out = registry.call("list_servers")
    assert out["errors"][0]["code"] == "PolicyRejected"
    assert out["data"] is None


# ---------------------------------------------------------------------------
# get_nginx_info / status
# ---------------------------------------------------------------------------

def test_get_nginx_info_parses_version_and_modules(wired):
    wired()
    out = registry.call("get_nginx_info", server_id="lab-nginx")
    assert out["errors"] == []
    assert out["data"]["version"] == "nginx/1.22.1"
    assert "http_ssl_module" in out["data"]["modules"]
    assert out["data"]["compiled_paths"]["sbin-path"] == "/usr/sbin/nginx"
    assert out["data"]["capabilities"]["platform"]["os"] == "Debian GNU/Linux 12"


def test_get_nginx_status_reports_service_processes_and_sockets(wired):
    wired()
    out = registry.call("get_nginx_status", server_id="lab-nginx")
    assert out["data"]["service"]["manager"] == "systemd"
    assert out["data"]["service"]["state"] == "active"
    assert out["data"]["master"]["pid"] == 812
    assert out["data"]["listening_ports"] == [443], "Send-Q must not be read as a port"
    assert {s["protocol"] for s in out["data"]["listening_sockets"]} == {"tcp", "udp"}
    assert any("does not say it is serving" in lim or "Neither says" in lim
               for lim in out["limitations"])


def test_non_systemd_host_is_explicit_not_fabricated(wired):
    transport = FakeTransport({"service_status": ok("manager:none\n")})
    wired(transport, document(nginx={"service_manager": "auto"}))
    out = registry.call("get_nginx_status", server_id="lab-nginx")
    assert out["data"]["service"]["manager"] == "none"
    assert out["data"]["service"]["state"] == "unknown"
    assert any("neither systemd nor" in lim for lim in out["limitations"])


def test_hidden_socket_owner_is_stated(wired):
    transport = FakeTransport(
        {"listening_sockets": ok("tcp LISTEN 0 511 0.0.0.0:443 0.0.0.0:*\n")}
    )
    wired(transport)
    out = registry.call("get_nginx_status", server_id="lab-nginx")
    assert out["data"]["listening_sockets"][0]["process"] is None
    assert any("root-only" in lim for lim in out["limitations"])


# ---------------------------------------------------------------------------
# config + vhosts
# ---------------------------------------------------------------------------

def test_get_nginx_config_lists_files_without_dumping_everything(wired):
    wired()
    out = registry.call("get_nginx_config", server_id="lab-nginx")
    assert out["data"]["file_count"] == 1
    assert out["data"]["text"] is None


def test_get_nginx_config_rejects_an_arbitrary_path(wired):
    wired()
    out = registry.call("get_nginx_config", server_id="lab-nginx", config_file="/etc/shadow")
    assert out["data"]["text"] is None
    assert any("not one of the files" in lim for lim in out["limitations"])


def test_get_nginx_config_redacts_the_returned_slice(wired):
    wired()
    out = registry.call("get_nginx_config", server_id="lab-nginx",
                        config_file="/etc/nginx/nginx.conf")
    assert "DUMMY-SECRET-TOKEN" not in out["data"]["text"]
    assert out["redacted"] is True


def test_list_virtual_hosts_extracts_names_and_upstreams(wired):
    wired()
    out = registry.call("list_virtual_hosts", server_id="lab-nginx")
    host = out["data"]["virtual_hosts"][0]
    assert host["server_names"] == ["shop.example.com"]
    assert out["data"]["upstreams"][0]["name"] == "app_backend"
    assert host["tls_key_references"][0]["read"] is False


def test_list_virtual_hosts_filter_by_server_name(wired):
    wired()
    assert registry.call("list_virtual_hosts", server_id="lab-nginx",
                         server_name="shop.example.com")["total"] == 1
    assert registry.call("list_virtual_hosts", server_id="lab-nginx",
                         server_name="absent.example.com")["total"] == 0


def test_test_nginx_config_valid(wired):
    wired()
    out = registry.call("test_nginx_config", server_id="lab-nginx")
    assert out["data"]["valid"] is True
    assert out["exit_status"] == 0
    assert any("does not reload or restart" in lim for lim in out["limitations"])


def test_test_nginx_config_invalid_reports_source_reference(wired):
    bad = CommandResult(
        1,
        'nginx: [emerg] unknown directive "proxy_psas" in /etc/nginx/conf.d/bad.conf:7\n'
        "nginx: configuration file /etc/nginx/nginx.conf test failed\n",
        "", False, 5,
    )
    wired(FakeTransport({"nginx_test_config": bad}))
    out = registry.call("test_nginx_config", server_id="lab-nginx")
    assert out["data"]["valid"] is False
    assert out["exit_status"] == 1
    assert out["data"]["errors"][0]["source"] == {"file": "/etc/nginx/conf.d/bad.conf", "line": 7}


# ---------------------------------------------------------------------------
# logs
# ---------------------------------------------------------------------------

def test_get_recent_logs_parses_and_redacts(wired):
    wired(FakeTransport({"tail_log": ok(ACCESS_LOG)}))
    out = registry.call("get_recent_logs", server_id="lab-nginx", log_id="access")
    assert out["total"] == 2
    assert out["data"]["entries"][0]["status"] == 502
    assert "DUMMY-SECRET-TOKEN" not in str(out["data"]["entries"])
    assert out["redacted"] is True


def test_get_recent_logs_unapproved_source_is_policy_rejected(wired):
    wired()
    out = registry.call("get_recent_logs", server_id="lab-nginx", log_id="/etc/shadow")
    assert out["errors"][0]["code"] == "PolicyRejected"
    assert out["data"] is None


def test_get_recent_logs_status_filter(wired):
    wired(FakeTransport({"tail_log": ok(ACCESS_LOG)}))
    out = registry.call("get_recent_logs", server_id="lab-nginx", log_id="access",
                        status_class="5xx")
    assert out["total"] == 1


def test_summarize_errors_counts_and_flags_the_sample(wired):
    wired(FakeTransport({"tail_log": ok(ACCESS_LOG)}))
    out = registry.call("summarize_errors", server_id="lab-nginx", error_log_id="unit")
    assert out["data"]["access"]["status_classes"]["5xx"] == 1
    assert out["data"]["errors"]["connection_failures"] == 1
    assert "sample" in out["data"]
    assert any("not a count for a time period" in lim for lim in out["limitations"])


def test_summarize_errors_returns_partial_when_one_source_fails(wired):
    """An unreadable access log must not hide what the error log says."""
    denied = CommandResult(1, "", "tail: cannot open '/var/log/nginx/access.log': Permission denied",
                           False, 3)
    wired(FakeTransport({"tail_log": denied}))
    out = registry.call("summarize_errors", server_id="lab-nginx", error_log_id="unit")
    assert out["errors"], "the failure must be reported"
    assert out["errors"][0]["code"] == "AccessDenied"
    assert out["data"]["errors"]["connection_failures"] == 1, "the error log still summarised"


# ---------------------------------------------------------------------------
# certificates
# ---------------------------------------------------------------------------

def test_inspect_tls_certificate_lists_then_inspects(wired):
    wired()
    listing = registry.call("inspect_tls_certificate", server_id="lab-nginx")
    assert listing["data"]["certificates"][0]["path"] == "/etc/nginx/ssl/shop.pem"
    cert_id = listing["data"]["certificates"][0]["cert_id"]

    detail = registry.call("inspect_tls_certificate", server_id="lab-nginx", cert_id=cert_id)
    assert detail["data"]["inspected"]["subject"].endswith("CN = shop.example.com")
    assert detail["data"]["inspected"]["days_until_expiry"] > 0


def test_inspect_tls_certificate_refuses_a_private_key(wired):
    wired()
    out = registry.call("inspect_tls_certificate", server_id="lab-nginx",
                        cert_path="/etc/nginx/ssl/shop.key")
    assert out["errors"][0]["code"] == "PolicyRejected"


def test_inspect_tls_certificate_refuses_an_unconfigured_path(wired):
    wired()
    out = registry.call("inspect_tls_certificate", server_id="lab-nginx",
                        cert_path="/etc/nginx/ssl/other.pem")
    assert out["errors"][0]["code"] == "PolicyRejected"
    assert "not referenced" in out["errors"][0]["message"]


def test_symlink_escaping_the_root_is_refused(wired):
    """The pre-read root check passes; the resolved path is what stops it."""
    escaping = ok("resolved:/root/.ssh/id_rsa\nstat:root root 600 regular file")
    wired(FakeTransport({"resolve_path": escaping}))
    out = registry.call("inspect_tls_certificate", server_id="lab-nginx", cert_id="cert-0")
    assert out["errors"][0]["code"] == "PolicyRejected"
    assert "outside the approved roots" in out["errors"][0]["message"]


# ---------------------------------------------------------------------------
# upstream probes
# ---------------------------------------------------------------------------

def test_check_upstream_connectivity_runs_the_chain(wired):
    wired()
    out = registry.call("check_upstream_connectivity", server_id="lab-nginx",
                        upstream_id="app")
    checks = {c["check"]: c for c in out["data"]["checks"]}
    assert checks["dns"]["outcome"] == "resolved"
    assert checks["tcp"]["outcome"] == "open"
    assert checks["tls"]["outcome"] == "handshake_ok"
    assert "http" not in checks, "http must not run unless requested and approved"
    assert out["data"]["reachable"] is True


def test_probe_chain_stops_after_a_failure(wired):
    wired(FakeTransport({"probe_dns": ok("")}))
    out = registry.call("check_upstream_connectivity", server_id="lab-nginx",
                        upstream_id="app")
    checks = {c["check"]: c for c in out["data"]["checks"]}
    assert checks["dns"]["outcome"] == "unresolved"
    assert checks["tcp"]["outcome"] == "not_run"


def test_http_probe_refused_for_unapproved_upstream(wired):
    wired()
    out = registry.call("check_upstream_connectivity", server_id="lab-nginx",
                        upstream_id="app", checks=["http"])
    assert out["errors"][0]["code"] == "PolicyRejected"


def test_http_probe_runs_when_explicitly_enabled(wired):
    wired()
    out = registry.call("check_upstream_connectivity", server_id="lab-nginx",
                        upstream_id="api", checks=["http"], http_path="/healthz")
    http = out["data"]["checks"][0]
    assert http["status"] == 200
    assert http["followed_redirects"] is False


def test_unapproved_destination_is_rejected(wired):
    wired()
    out = registry.call("check_upstream_connectivity", server_id="lab-nginx",
                        configured_host="evil.example.com")
    assert out["errors"][0]["code"] == "PolicyRejected"
    assert "Discovery in a config is not approval" in out["errors"][0]["message"]


def test_pinned_address_mismatch_stops_probing(wired):
    wired(FakeTransport({"probe_dns": ok("10.6.6.6  STREAM pinned\n")}))
    out = registry.call("check_upstream_connectivity", server_id="lab-nginx",
                        upstream_id="pinned", checks=["dns"])
    assert out["errors"][0]["code"] == "PolicyRejected"
    assert "expected_addresses" in out["errors"][0]["message"]


def test_probe_limitations_are_always_stated(wired):
    wired()
    out = registry.call("check_upstream_connectivity", server_id="lab-nginx", upstream_id="app")
    joined = " ".join(out["limitations"])
    assert "does not prove NGINX can reach" in joined
    assert "consume resources on the destination" in joined


# ---------------------------------------------------------------------------
# errors and edge cases
# ---------------------------------------------------------------------------

def test_unknown_server_is_not_found(wired):
    wired()
    out = registry.call("get_nginx_info", server_id="nope")
    assert out["errors"][0]["code"] == "NotFound"
    assert out["data"] is None


def test_permission_denied_is_distinguished_from_not_found(wired):
    denied = CommandResult(1, "", "nginx: [emerg] open() \"/etc/nginx/nginx.conf\" failed "
                                  "(13: Permission denied)", False, 3)
    wired(FakeTransport({"nginx_test_config": denied}))
    out = registry.call("test_nginx_config", server_id="lab-nginx")
    assert out["errors"][0]["code"] == "AccessDenied"


def test_missing_capability_is_unsupported_not_a_crash(wired):
    caps = CAPABILITIES.replace("bin:openssl=yes", "bin:openssl=no")
    wired(FakeTransport({"capabilities": ok(caps)}))
    out = registry.call("inspect_tls_certificate", server_id="lab-nginx")
    assert out["errors"][0]["code"] == "Unsupported"
    assert "Nothing was installed" in out["errors"][0]["message"]


def test_timeout_is_surfaced_as_timeout(wired):
    from app.core.errors import NginxMcpError as E

    transport = FakeTransport({"nginx_version": E(ErrorCode.TIMEOUT, "took too long", "lab-nginx")})
    wired(transport)
    out = registry.call("get_nginx_info", server_id="lab-nginx")
    assert out["errors"][0]["code"] == "Timeout"


def test_unexpected_exception_is_sanitised(wired, monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("/secret/path/in/traceback")

    wired()
    monkeypatch.setattr("app.services.ops.run_op", boom)
    out = registry.call("get_nginx_info", server_id="lab-nginx")
    assert out["errors"][0]["code"] == "CouldNotDetermine"
    assert "/secret/path" not in out["errors"][0]["message"]


# ---------------------------------------------------------------------------
# snapshot
# ---------------------------------------------------------------------------

def test_snapshot_collects_every_section(wired):
    wired(FakeTransport({"tail_log": ok(ACCESS_LOG)}))
    out = registry.call("collect_diagnostic_snapshot", server_id="lab-nginx")
    assert {"nginx_info", "status", "config_test", "virtual_hosts", "error_summary",
            "certificates"} <= set(out["data"]["sections"])
    assert out["data"]["sections_failed"] == []


def test_snapshot_is_partial_when_a_section_fails(wired):
    denied = CommandResult(1, "", "Permission denied", False, 2)
    wired(FakeTransport({"nginx_test_config": denied, "tail_log": ok(ACCESS_LOG)}))
    out = registry.call("collect_diagnostic_snapshot", server_id="lab-nginx")
    assert "config_test" in out["data"]["sections_failed"]
    assert out["data"]["sections"]["status"]["data"] is not None, "other sections still returned"


def test_snapshot_does_not_probe_upstreams_by_default(wired):
    transport = FakeTransport({"tail_log": ok(ACCESS_LOG)})
    wired(transport)
    registry.call("collect_diagnostic_snapshot", server_id="lab-nginx")
    assert not [op for op, _ in transport.calls if op.startswith("probe_")]


def test_snapshot_probes_only_named_approved_upstreams(wired):
    transport = FakeTransport({"tail_log": ok(ACCESS_LOG)})
    wired(transport)
    out = registry.call("collect_diagnostic_snapshot", server_id="lab-nginx",
                        include_upstreams=["app"])
    assert "upstream:app" in out["data"]["sections"]
    assert [op for op, _ in transport.calls if op.startswith("probe_")]


def test_snapshot_reuses_the_tool_implementations(wired):
    """Sections are the individual tools' own envelopes, not a parallel copy."""
    wired(FakeTransport({"tail_log": ok(ACCESS_LOG)}))
    out = registry.call("collect_diagnostic_snapshot", server_id="lab-nginx")
    assert out["data"]["sections"]["status"]["operation"] == "get_nginx_status"
    assert out["data"]["sections"]["nginx_info"]["operation"] == "get_nginx_info"
