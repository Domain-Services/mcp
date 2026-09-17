"""Host-key verification. Requires paramiko; skipped when it is absent."""

from __future__ import annotations

import pytest

paramiko = pytest.importorskip("paramiko")

from app.core.errors import ErrorCode, NginxMcpError  # noqa: E402
from app.inventory import build_inventory  # noqa: E402
from app.services import ssh  # noqa: E402
from tests.conftest import document  # noqa: E402


class FakeKey:
    def get_name(self):
        return "ssh-ed25519"

    def asbytes(self):
        return b"fake-host-key-bytes"


def test_unknown_host_key_is_rejected():
    """There is no AutoAddPolicy anywhere in this server."""
    with pytest.raises(NginxMcpError) as excinfo:
        ssh.StrictRejectPolicy().missing_host_key(None, "nginx1.lab.example.com", FakeKey())
    assert excinfo.value.code is ErrorCode.HOST_KEY_MISMATCH
    assert "not in known_hosts" in str(excinfo.value)


def test_no_policy_accepts_unknown_keys():
    assert not isinstance(ssh.StrictRejectPolicy(), paramiko.AutoAddPolicy)
    assert not isinstance(ssh.StrictRejectPolicy(), paramiko.WarningPolicy)


def test_missing_known_hosts_file_fails_closed(tmp_path=None):
    server = build_inventory(
        document(ssh={"known_hosts_path": "/nonexistent/known_hosts"})
    ).get("lab-nginx")
    with pytest.raises(NginxMcpError) as excinfo:
        ssh._build_client(server)
    assert excinfo.value.code is ErrorCode.HOST_KEY_MISMATCH


def test_fingerprint_format():
    fingerprint = ssh._fingerprint(FakeKey())
    assert fingerprint.startswith("SHA256:")
    assert "=" not in fingerprint


def test_pinned_fingerprint_mismatch_is_refused():
    server = build_inventory(
        document(ssh={"host_key_fingerprints": ["SHA256:definitely-not-this-one"]})
    ).get("lab-nginx")

    class FakeTransport:
        def get_remote_server_key(self):
            return FakeKey()

    class FakeClient:
        def get_transport(self):
            return FakeTransport()

        def close(self):
            self.closed = True

    with pytest.raises(NginxMcpError) as excinfo:
        ssh._verify_pinned_fingerprint(FakeClient(), server)
    assert excinfo.value.code is ErrorCode.HOST_KEY_MISMATCH
    assert "pinned host_key_fingerprints" in str(excinfo.value)


def test_pinned_fingerprint_match_passes():
    actual = ssh._fingerprint(FakeKey())
    server = build_inventory(document(ssh={"host_key_fingerprints": [actual]})).get("lab-nginx")

    class FakeTransport:
        def get_remote_server_key(self):
            return FakeKey()

    class FakeClient:
        def get_transport(self):
            return FakeTransport()

    ssh._verify_pinned_fingerprint(FakeClient(), server)  # must not raise


def test_no_pin_configured_is_allowed(server):
    """known_hosts alone is sufficient; pinning is an extra, not a requirement."""
    ssh._verify_pinned_fingerprint(object(), server)
