"""Inventory validation: the file is the policy, so its rules are load-bearing."""

from __future__ import annotations

import pytest

from app.core.errors import ErrorCode, NginxMcpError, PolicyError
from app.inventory import InventoryError, build_inventory
from tests.conftest import document


def test_valid_inventory_loads(inventory):
    server = inventory.get("lab-nginx")
    assert server.ssh.hostname == "nginx1.lab.example.com"
    assert [log.id for log in server.logs] == ["access", "error", "unit"]
    assert server.upstream("app").ports == (8080, 8443)


def test_duplicate_server_id_rejected():
    doc = document()
    doc["servers"].append(dict(doc["servers"][0]))
    with pytest.raises(InventoryError, match="duplicate server id"):
        build_inventory(doc)


def test_duplicate_log_id_rejected():
    doc = document(logs=[
        {"id": "access", "kind": "access", "path": "/var/log/nginx/a.log"},
        {"id": "access", "kind": "error", "path": "/var/log/nginx/b.log"},
    ])
    with pytest.raises(InventoryError, match="duplicate id"):
        build_inventory(doc)


@pytest.mark.parametrize("secret_key", ["password", "passphrase", "private_key", "key_data"])
def test_inline_credentials_rejected(secret_key):
    doc = document(ssh={"credential_ref": {"type": "ssh_key_file", "path": "/k",
                                           secret_key: "hunter2"}})
    with pytest.raises(InventoryError, match="must not contain"):
        build_inventory(doc)


def test_non_strict_host_key_verification_rejected():
    doc = document(ssh={"host_key_verification": "accept-new"})
    with pytest.raises(InventoryError, match="only 'strict' is supported"):
        build_inventory(doc)


@pytest.mark.parametrize(
    "bad_path",
    ["etc/nginx", "/etc/nginx/../../root", "/etc/nginx\nrm -rf /", "/etc/ngi\x00nx"],
)
def test_bad_config_roots_rejected(bad_path):
    with pytest.raises(InventoryError):
        build_inventory(document(nginx={"config_roots": [bad_path]}))


@pytest.mark.parametrize("bad_user", ["root; rm -rf /", "Bad User", "-oProxyCommand=x", ""])
def test_bad_username_rejected(bad_user):
    with pytest.raises(InventoryError):
        build_inventory(document(ssh={"username": bad_user}))


def test_http_probe_requires_explicit_paths():
    doc = document(upstreams=[{"id": "u", "host": "h.example.com", "ports": [443],
                               "allow": ["http"]}])
    with pytest.raises(InventoryError, match="http.paths is missing"):
        build_inventory(doc)


def test_http_method_restricted_to_get_head():
    doc = document(upstreams=[{"id": "u", "host": "h.example.com", "ports": [443],
                               "allow": ["http"],
                               "http": {"paths": ["/x"], "method": "POST"}}])
    with pytest.raises(InventoryError, match="must be GET or HEAD"):
        build_inventory(doc)


@pytest.mark.parametrize(
    "metadata_host",
    ["169.254.169.254", "169.254.170.2", "metadata.google.internal", "100.100.100.200"],
)
def test_metadata_endpoints_cannot_be_approved(metadata_host):
    doc = document(upstreams=[{"id": "u", "host": metadata_host, "ports": [80], "allow": ["tcp"]}])
    with pytest.raises(PolicyError, match="metadata endpoint"):
        build_inventory(doc)


def test_private_addresses_are_allowed_as_upstreams():
    """RFC1918 is a normal upstream; only metadata endpoints are banned outright."""
    doc = document(upstreams=[{"id": "u", "host": "192.168.10.5", "ports": [8080],
                               "allow": ["tcp"]}])
    assert build_inventory(doc).get("lab-nginx").upstream("u").host == "192.168.10.5"


def test_unknown_server_id_is_not_found(inventory):
    with pytest.raises(NginxMcpError) as excinfo:
        inventory.get("no-such-host")
    assert excinfo.value.code is ErrorCode.NOT_FOUND


@pytest.mark.parametrize("bad_id", ["../etc", "a b", "x;y", "-leading", "", "z" * 80])
def test_malformed_server_id_is_invalid_input(inventory, bad_id):
    with pytest.raises(NginxMcpError) as excinfo:
        inventory.get(bad_id)
    assert excinfo.value.code is ErrorCode.INVALID_INPUT


def test_limits_can_only_tighten_global_ceilings():
    """An inventory may lower a ceiling; a larger value is clamped, not honoured."""
    from app import config

    doc = document(limits={"command_timeout": 99_999, "max_log_lines": 5})
    server = build_inventory(doc).get("lab-nginx")
    assert server.limits.command_timeout == config.settings.command_timeout
    assert server.limits.max_log_lines == 5


def test_public_metadata_hides_connection_details(server):
    public = server.public_metadata()
    blob = repr(public)
    assert "nginx1.lab.example.com" not in blob
    assert "nginx-diag" not in blob
    assert "nginx_diag_key" not in blob
    assert public["server_id"] == "lab-nginx"
    assert {u["id"] for u in public["approved_upstreams"]} == {"app", "api", "pinned"}


def test_public_metadata_reports_http_enablement(server):
    upstreams = {u["id"]: u for u in server.public_metadata()["approved_upstreams"]}
    assert upstreams["api"]["http_enabled"] is True
    assert upstreams["app"]["http_enabled"] is False


def test_unapproved_log_source_rejected(server):
    with pytest.raises(PolicyError, match="not approved"):
        server.log_source("secrets")


def test_unapproved_upstream_rejected(server):
    with pytest.raises(PolicyError, match="not approved"):
        server.upstream("evil")


def test_sudo_wrapper_requires_wrapper_path():
    doc = document(nginx={"privilege": "sudo_wrapper", "wrapper": None})
    with pytest.raises(InventoryError, match="requires 'wrapper'"):
        build_inventory(doc)


def test_sudo_nginx_privilege_mode_does_not_exist():
    """`sudo nginx` with arguments is arbitrary file read; there is no such mode."""
    doc = document(nginx={"privilege": "sudo_nginx"})
    with pytest.raises(InventoryError, match="must be one of"):
        build_inventory(doc)
