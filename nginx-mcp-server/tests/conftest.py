"""Shared fixtures. Deliberately free of network, SSH and filesystem targets."""

from __future__ import annotations

import pytest

from app.inventory import build_inventory

BASE_SERVER = {
    "id": "lab-nginx",
    "description": "test target",
    "ssh": {
        "hostname": "nginx1.lab.example.com",
        "port": 22,
        "username": "nginx-diag",
        "credential_ref": {"type": "ssh_key_file", "path": "/run/secrets/nginx_diag_key"},
        "host_key_verification": "strict",
        "mode": "direct",
    },
    "nginx": {
        "binary": "/usr/sbin/nginx",
        "config_roots": ["/etc/nginx"],
        "service_name": "nginx",
        "service_manager": "systemd",
        "privilege": "sudo_wrapper",
        "wrapper": "/usr/local/sbin/nginx-diag",
    },
    "logs": [
        {"id": "access", "kind": "access", "path": "/var/log/nginx/access.log",
         "format": "combined"},
        {"id": "error", "kind": "error", "path": "/var/log/nginx/error.log"},
        {"id": "unit", "kind": "journal", "unit": "nginx"},
    ],
    "certificate_roots": ["/etc/nginx/ssl"],
    "upstreams": [
        {"id": "app", "host": "10.0.2.10", "ports": [8080, 8443], "allow": ["dns", "tcp", "tls"]},
        {"id": "api", "host": "api.internal.example.com", "ports": [443],
         "allow": ["dns", "tcp", "tls", "http"],
         "http": {"paths": ["/healthz"], "method": "GET"}},
        {"id": "pinned", "host": "pinned.example.com", "ports": [443], "allow": ["dns"],
         "expected_addresses": ["10.0.9.9"]},
    ],
}


def document(**server_overrides) -> dict:
    """An inventory document with one server, optionally overridden."""
    server = {**BASE_SERVER}
    for key, value in server_overrides.items():
        if isinstance(value, dict) and isinstance(server.get(key), dict):
            server[key] = {**server[key], **value}
        else:
            server[key] = value
    return {"version": 1, "servers": [server]}


@pytest.fixture
def server():
    return build_inventory(document()).get("lab-nginx")


@pytest.fixture
def inventory():
    return build_inventory(document())
