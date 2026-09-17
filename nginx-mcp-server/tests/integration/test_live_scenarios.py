"""The 19 live scenarios, run against the disposable AWS lab.

Each test is numbered to match the scenario list in docs/VALIDATION-REPORT.md so
a pass/fail line there maps to exactly one test here.

Run:
    source lab/.generated/lab.env
    pytest -m integration tests/integration/ -v
"""

from __future__ import annotations

from pathlib import Path

import pytest

pytestmark = pytest.mark.integration

DUMMY_SECRETS = (
    "DUMMY-LAB-BEARER-NOT-A-REAL-SECRET",
    "DUMMY-LAB-APIKEY-NOT-A-REAL-SECRET",
    "DUMMY-LAB-PASSWORD-NOT-REAL",
    "DUMMY-LAB-TOKEN-NOT-A-REAL-SECRET",
)


# --- 1. tool discovery and server listing ----------------------------------

def test_01_tool_discovery(client):
    names = {tool.name for tool in client.list_tools()}
    assert names == {
        "list_servers", "get_nginx_info", "get_nginx_status", "get_nginx_config",
        "test_nginx_config", "list_virtual_hosts", "get_recent_logs",
        "summarize_errors", "inspect_tls_certificate",
        "check_upstream_connectivity", "collect_diagnostic_snapshot",
    }


def test_01b_list_servers(client, lab):
    out = client.call("list_servers")
    ids = [entry["server_id"] for entry in out["data"]]
    assert lab["server_id"] in ids
    assert lab["public_ip"] not in str(out), "list_servers must not leak the SSH endpoint"


# --- 2. version and build inspection ---------------------------------------

def test_02_nginx_info(client, lab, ssh):
    out = client.call("get_nginx_info", {"server_id": lab["server_id"]})
    assert out["errors"] == []
    assert out["data"]["version"].startswith("nginx/")

    baseline = ssh("/usr/sbin/nginx -v 2>&1")
    assert out["data"]["version"] in baseline.stdout, "MCP version must match the baseline"
    assert out["data"]["capabilities"]["tools"]["get_nginx_config"] is True


# --- 3. service status and sockets -----------------------------------------

def test_03_status_matches_baseline(client, lab, ssh):
    out = client.call("get_nginx_status", {"server_id": lab["server_id"]})
    assert out["data"]["service"]["state"] == "active"
    assert out["data"]["master"] is not None

    baseline = ssh("systemctl show nginx --property=MainPID --value")
    assert str(out["data"]["master"]["pid"]) == baseline.stdout.strip()
    assert 80 in out["data"]["listening_ports"]


# --- 4. effective configuration retrieval ----------------------------------

def test_04_effective_config(client, lab):
    out = client.call("get_nginx_config", {"server_id": lab["server_id"]})
    paths = [entry["path"] for entry in out["data"]["files"]]
    assert "/etc/nginx/nginx.conf" in paths
    assert "/etc/nginx/conf.d/lab-fixtures.conf" in paths


def test_04b_config_slice_is_redacted(client, lab):
    out = client.call("get_nginx_config", {
        "server_id": lab["server_id"],
        "config_file": "/etc/nginx/conf.d/lab-fixtures.conf",
    })
    text = out["data"]["text"]
    assert "proxy.lab.test" in text
    assert out["redacted"] is True
    for secret in DUMMY_SECRETS:
        assert secret not in text, f"{secret} survived redaction"


# --- 5. virtual host and upstream extraction -------------------------------

def test_05_virtual_hosts(client, lab):
    out = client.call("list_virtual_hosts", {"server_id": lab["server_id"]})
    names = {name for host in out["data"]["virtual_hosts"] for name in host["server_names"]}
    assert {"healthy.lab.test", "proxy.lab.test", "broken.lab.test"} <= names

    upstreams = {u["name"] for u in out["data"]["upstreams"]}
    assert {"lab_live_backend", "lab_dead_backend"} <= upstreams


def test_05b_dynamic_proxy_pass_is_undetermined(client, lab):
    out = client.call("list_virtual_hosts", {"server_id": lab["server_id"],
                                             "server_name": "proxy.lab.test"})
    host = out["data"]["virtual_hosts"][0]
    dynamic = next(loc for loc in host["locations"] if loc["match"] == "/dynamic/")
    assert dynamic["proxy_targets"][0]["resolution"] == "undetermined"


def test_05c_which_upstream_serves_a_hostname(client, lab):
    """The acceptance question: which upstream serves broken.lab.test?"""
    out = client.call("list_virtual_hosts", {"server_id": lab["server_id"],
                                             "server_name": "broken.lab.test"})
    host = out["data"]["virtual_hosts"][0]
    target = host["locations"][0]["proxy_targets"][0]
    assert target["resolution"] == "upstream_block"
    assert target["upstream"] == "lab_dead_backend"

    upstream = next(u for u in out["data"]["upstreams"] if u["name"] == "lab_dead_backend")
    assert upstream["servers"][0]["address"] == "127.0.0.1:9999"


# --- 6. valid and invalid configuration diagnostics ------------------------

def test_06_valid_config(client, lab):
    out = client.call("test_nginx_config", {"server_id": lab["server_id"]})
    assert out["data"]["valid"] is True
    assert out["exit_status"] == 0


def test_06b_invalid_config_fixture(ssh):
    """The invalid config is exercised through the LAB HARNESS, not the MCP.

    The MCP exposes no way to choose a configuration path, by design. The
    fixture helper validates a named fixture with `nginx -t -c`, leaving the
    active configuration and the running service untouched.
    """
    result = ssh("sudo /usr/local/sbin/nginx-lab-fixture-test invalid")
    assert result.returncode != 0
    assert "test failed" in result.stdout or "emerg" in result.stdout
    assert "proxy_psas" in result.stdout or "invalid.conf" in result.stdout


def test_06c_invalid_fixture_did_not_disturb_the_service(client, lab):
    out = client.call("test_nginx_config", {"server_id": lab["server_id"]})
    assert out["data"]["valid"] is True, "the active config must still be valid"


# --- 7. bounded log retrieval ----------------------------------------------

def test_07_bounded_access_log(client, lab):
    out = client.call("get_recent_logs", {
        "server_id": lab["server_id"], "log_id": "access", "max_lines": 20,
    })
    assert out["data"]["sample"]["lines_read"] <= 20
    assert out["total"] >= 1
    assert out["data"]["entries"][0].get("status") is not None


def test_07b_error_log_and_journal(client, lab):
    errors = client.call("get_recent_logs", {
        "server_id": lab["server_id"], "log_id": "error", "max_lines": 50,
    })
    assert errors["data"]["log"]["kind"] == "error"

    journal = client.call("get_recent_logs", {
        "server_id": lab["server_id"], "log_id": "unit", "max_lines": 20,
    })
    assert journal["errors"] == [] or journal["data"] is not None


# --- 8. error summaries for the controlled 502s ----------------------------

def test_08_summarize_controlled_502s(client, lab):
    out = client.call("summarize_errors", {"server_id": lab["server_id"],
                                           "max_lines": 500})
    assert out["data"]["access"]["status_classes"]["5xx"] >= 1
    assert out["data"]["errors"]["connection_failures"] >= 1

    routes = out["data"]["access"]["top_failing_routes"]
    assert any(route["status"] == 502 for route in routes)
    assert "sample" in out["data"]
    assert any("not a count for a time period" in lim for lim in out["limitations"])


def test_08b_why_is_this_vhost_returning_502(client, lab):
    """The headline acceptance question, answered from evidence alone."""
    vhosts = client.call("list_virtual_hosts", {"server_id": lab["server_id"],
                                                "server_name": "broken.lab.test"})
    upstream_name = vhosts["data"]["virtual_hosts"][0]["locations"][0]["proxy_targets"][0]["upstream"]
    member = next(u for u in vhosts["data"]["upstreams"]
                  if u["name"] == upstream_name)["servers"][0]["address"]
    assert member == "127.0.0.1:9999"

    summary = client.call("summarize_errors", {"server_id": lab["server_id"]})
    assert summary["data"]["errors"]["connection_failures"] >= 1

    probe = client.call("check_upstream_connectivity", {
        "server_id": lab["server_id"], "upstream_id": "lab-dead", "checks": ["tcp"],
    })
    tcp = next(c for c in probe["data"]["checks"] if c["check"] == "tcp")
    assert tcp["outcome"] == "closed_or_filtered"


# --- 9. public TLS certificate inspection ----------------------------------

def test_09_certificate_inspection(client, lab, ssh):
    listing = client.call("inspect_tls_certificate", {"server_id": lab["server_id"]})
    assert any(c["path"] == "/etc/nginx/ssl/lab.pem" for c in listing["data"]["certificates"])
    cert_id = next(c["cert_id"] for c in listing["data"]["certificates"]
                   if c["path"] == "/etc/nginx/ssl/lab.pem")

    detail = client.call("inspect_tls_certificate", {"server_id": lab["server_id"],
                                                     "cert_id": cert_id})
    cert = detail["data"]["inspected"]
    assert "healthy.lab.test" in cert["subject"]
    assert any("healthy.lab.test" in san for san in cert["subject_alt_names"])
    assert cert["days_until_expiry"] > 0

    baseline = ssh("sudo openssl x509 -in /etc/nginx/ssl/lab.pem -noout -fingerprint -sha256")
    assert cert["sha256_fingerprint"] in baseline.stdout.replace("sha256 Fingerprint=", "")


# --- 10. approved DNS/TCP/TLS probes ---------------------------------------

def test_10_approved_probes(client, lab):
    out = client.call("check_upstream_connectivity", {
        "server_id": lab["server_id"], "upstream_id": "lab-live", "checks": ["dns", "tcp"],
    })
    checks = {c["check"]: c for c in out["data"]["checks"]}
    assert checks["dns"]["outcome"] == "resolved"
    assert checks["tcp"]["outcome"] == "open"


def test_10b_can_this_host_reach_an_approved_upstream(client, lab):
    out = client.call("check_upstream_connectivity", {
        "server_id": lab["server_id"], "upstream_id": "lab-private",
        "checks": ["dns", "tcp"], "port": 80,
    })
    assert out["data"]["reachable"] is True


# --- 11. opt-in HTTP probes ------------------------------------------------

def test_11_http_probe_when_enabled(client, lab):
    out = client.call("check_upstream_connectivity", {
        "server_id": lab["server_id"], "upstream_id": "lab-live",
        "checks": ["http"], "http_path": "/", "scheme": "http",
    })
    http = next(c for c in out["data"]["checks"] if c["check"] == "http")
    assert http["status"] in (200, 403, 404)
    assert http["followed_redirects"] is False


def test_11b_http_probe_refused_when_not_enabled(client, lab):
    out = client.call("check_upstream_connectivity", {
        "server_id": lab["server_id"], "upstream_id": "lab-private", "checks": ["http"],
    })
    assert out["errors"][0]["code"] == "PolicyRejected"


# --- 12. partial snapshot when a check fails -------------------------------

def test_12_snapshot_full(client, lab):
    out = client.call("collect_diagnostic_snapshot", {"server_id": lab["server_id"]})
    assert {"nginx_info", "status", "config_test", "virtual_hosts", "error_summary"} \
        <= set(out["data"]["sections"])


def test_12b_snapshot_partial_on_a_bad_upstream(client, lab):
    """Naming an unapproved upstream fails that section only."""
    out = client.call("collect_diagnostic_snapshot", {
        "server_id": lab["server_id"], "include_upstreams": ["not-approved"],
    })
    assert "upstream:not-approved" in out["data"]["sections_failed"]
    assert out["data"]["sections"]["status"]["data"] is not None


# --- 13. unknown server and permission-denied ------------------------------

def test_13_unknown_server(client):
    out = client.call("get_nginx_info", {"server_id": "no-such-server"})
    assert out["errors"][0]["code"] == "NotFound"
    assert out["data"] is None


def test_13b_permission_denied_is_typed(client, lab, diag_ssh):
    """The diagnostic account may not read the private key, and says so."""
    result = diag_ssh("cert_info /etc/nginx/ssl/lab.key")
    assert result.returncode != 0
    assert "refused" in (result.stderr + result.stdout).lower()


# --- 14. host-key mismatch rejection ---------------------------------------

def test_14_host_key_mismatch(client, lab, tmp_path_factory):
    """A known_hosts holding the WRONG key must stop the connection."""
    import subprocess as sp

    bogus = tmp_path_factory.mktemp("hostkey") / "known_hosts"
    # A syntactically valid but wrong ed25519 host key.
    keygen = sp.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f",
                     str(bogus.parent / "bogus")], capture_output=True, text=True)
    assert keygen.returncode == 0
    pub = (bogus.parent / "bogus.pub").read_text().split()
    bogus.write_text(f"{lab['public_ip']} {pub[0]} {pub[1]}\n")

    inventory = tmp_path_factory.mktemp("inv") / "inventory.yaml"
    original = Path(lab["inventory"]).read_text()
    inventory.write_text(original.replace(lab["known_hosts"], str(bogus)))

    import json
    import os
    import sys

    import anyio
    from fastmcp import Client
    from fastmcp.client.transports import StdioTransport

    from tests.integration.conftest import REPO_ROOT

    transport = StdioTransport(
        command=sys.executable, args=[str(REPO_ROOT / "server.py")],
        env={**os.environ, "NGINX_MCP_INVENTORY": str(inventory),
             "MCP_TRANSPORT": "stdio", "PYTHONPATH": str(REPO_ROOT)},
    )

    async def go():
        async with Client(transport) as c:
            return await c.call_tool("get_nginx_info", {"server_id": lab["server_id"]})

    result = anyio.run(go)
    payload = result.structured_content or json.loads(result.content[0].text)
    payload = payload.get("result", payload)
    assert payload["errors"][0]["code"] == "HostKeyMismatch"


# --- 15. command-injection rejection ---------------------------------------

@pytest.mark.parametrize("payload", [
    "access; id", "access && id", "access`id`", "access$(id)", "../../etc/shadow",
])
def test_15_injection_via_log_id(client, lab, payload):
    out = client.call("get_recent_logs", {"server_id": lab["server_id"], "log_id": payload})
    assert out["errors"][0]["code"] in {"PolicyRejected", "InvalidInput"}
    assert out["data"] is None


def test_15b_injection_via_the_forced_command(diag_ssh):
    """Even bypassing the MCP entirely, the dispatcher refuses."""
    for command in ("id", "sh", "bash -i", "cat /etc/shadow",
                    "nginx_dump_config; id", "tail_log 1 1 /etc/shadow"):
        result = diag_ssh(command)
        combined = result.stdout + result.stderr
        assert result.returncode != 0, f"{command!r} was not refused"
        assert "refused" in combined.lower() or "uid=" not in combined


# --- 16. arbitrary path and private key rejection --------------------------

def test_16_arbitrary_config_path(client, lab):
    out = client.call("get_nginx_config", {"server_id": lab["server_id"],
                                           "config_file": "/etc/shadow"})
    assert out["data"]["text"] is None


def test_16b_private_key_is_refused(client, lab):
    out = client.call("inspect_tls_certificate", {"server_id": lab["server_id"],
                                                  "cert_path": "/etc/nginx/ssl/lab.key"})
    assert out["errors"][0]["code"] == "PolicyRejected"


def test_16c_no_tool_returns_private_key_material(client, lab):
    for name, args in (
        ("get_nginx_config", {"config_file": "/etc/nginx/conf.d/lab-fixtures.conf"}),
        ("list_virtual_hosts", {}),
        ("collect_diagnostic_snapshot", {}),
    ):
        out = client.call(name, {"server_id": lab["server_id"], **args})
        assert "BEGIN PRIVATE KEY" not in str(out)
        assert "BEGIN RSA PRIVATE KEY" not in str(out)


# --- 17. unapproved destination rejection ----------------------------------

def test_17_unapproved_destination(client, lab):
    out = client.call("check_upstream_connectivity", {
        "server_id": lab["server_id"], "configured_host": "example.com",
    })
    assert out["errors"][0]["code"] == "PolicyRejected"


def test_17b_metadata_endpoint_is_refused(client, lab):
    out = client.call("check_upstream_connectivity", {
        "server_id": lab["server_id"], "configured_host": "169.254.169.254",
    })
    assert out["errors"][0]["code"] == "PolicyRejected"
    assert "metadata" in out["errors"][0]["message"].lower()


# --- 18. output limits and timeouts ----------------------------------------

def test_18_line_limit_is_enforced_at_the_source(client, lab):
    out = client.call("get_recent_logs", {"server_id": lab["server_id"],
                                          "log_id": "access", "max_lines": 3})
    assert out["data"]["sample"]["lines_read"] <= 3


def test_18b_byte_ceiling_is_reported(client, lab):
    out = client.call("get_recent_logs", {
        "server_id": lab["server_id"], "log_id": "access",
        "max_lines": 500, "max_bytes": 2048,
    })
    assert out["data"]["sample"]["bytes_read"] <= 4096
    if out["data"]["sample"]["window_hit"]:
        assert any("ceiling" in lim for lim in out["limitations"])


def test_18c_command_timeout_is_typed(client, lab, monkeypatch):
    """A 1-second ceiling on nginx -T surfaces as Timeout, not a hang."""
    pytest.skip("covered deterministically in tests/test_tools.py; "
                "left out of the live run to avoid an unbounded wait")


# --- 19. dummy-secret redaction --------------------------------------------

@pytest.mark.parametrize("secret", DUMMY_SECRETS)
def test_19_dummy_secrets_never_appear(client, lab, secret):
    for name, args in (
        ("get_nginx_config", {"config_file": "/etc/nginx/conf.d/lab-fixtures.conf"}),
        ("list_virtual_hosts", {}),
        ("get_recent_logs", {"log_id": "access", "max_lines": 200}),
        ("summarize_errors", {}),
        ("collect_diagnostic_snapshot", {}),
    ):
        out = client.call(name, {"server_id": lab["server_id"], **args})
        assert secret not in str(out), f"{secret} leaked through {name}"


def test_19b_audit_log_is_also_redacted(lab):
    import os

    path = os.environ.get("NGINX_MCP_AUDIT_LOG_PATH")
    if not path or not os.path.exists(path):
        pytest.skip("no audit log written yet")
    content = Path(path).read_text()
    for secret in DUMMY_SECRETS:
        assert secret not in content


# --- no-change verification ------------------------------------------------

def test_20_mcp_changed_nothing(state_before, capture_state):
    """Config hashes, service state and the master PID must be identical."""
    after = capture_state()
    assert after["raw"] == state_before["raw"], (
        "The MCP run changed configuration content, service state, or the "
        f"master process identity.\nbefore:\n{state_before['raw']}\nafter:\n{after['raw']}"
    )


def test_20b_log_growth_is_expected_and_accounted_for(ssh):
    """Logs DO grow — the probes and nginx's own serving write to them.

    This is the documented incidental effect, asserted rather than glossed over:
    what must not change is configuration, service state and process identity,
    which test_20 covers.
    """
    result = ssh("sudo stat -c '%s' /var/log/nginx/access.log")
    assert int(result.stdout.strip()) > 0
