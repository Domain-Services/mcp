"""Fixtures for the EJBCA MCP server tests.

The backend is faked at the HTTP exchange (`EjbcaClient._send`), not at the
tool boundary, so the tests exercise the real status-code mapping, the real
JSON handling and the real certificate parsing — everything except the socket.
"""

from __future__ import annotations

import base64
import datetime as dt
import json

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

CA_DN = "CN=ManagementCA,O=Example,C=SE"


def _make_cert(subject: str, *, issuer: str | None = None, ca: bool = False,
               days: int = 365, sans: tuple[str, ...] = ()) -> tuple[x509.Certificate, bytes]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name.from_rfc4514_string(subject)
    issuer_name = x509.Name.from_rfc4514_string(issuer or subject)
    now = dt.datetime.now(dt.timezone.utc)
    builder = (x509.CertificateBuilder()
               .subject_name(name).issuer_name(issuer_name)
               .public_key(key.public_key())
               .serial_number(0x1A2B3C4D)
               .not_valid_before(now - dt.timedelta(days=1))
               .not_valid_after(now + dt.timedelta(days=days))
               .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if sans:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False)
    cert = builder.sign(key, hashes.SHA256())
    return cert, cert.public_bytes(serialization.Encoding.DER)


@pytest.fixture(scope="session")
def ca_cert():
    return _make_cert(CA_DN, ca=True, days=3650)


@pytest.fixture(scope="session")
def leaf_cert():
    return _make_cert("CN=www.example.com,O=Example,C=SE", issuer=CA_DN,
                      days=20, sans=("www.example.com", "example.com"))


@pytest.fixture(scope="session")
def leaf_b64(leaf_cert):
    """The way EJBCA's *search* returns a certificate: base64 of base64 of DER.

    Verified against EJBCA CE 9.3.7 — `response_format` says "DER" and the
    field is double-encoded, so one decode leaves ASCII "MIID…".
    """
    return base64.b64encode(base64.b64encode(leaf_cert[1])).decode()


@pytest.fixture(scope="session")
def leaf_b64_single(leaf_cert):
    """The way EJBCA's *expiry* endpoint returns one: plain base64 DER.

    The two endpoints disagree, which is why certparse accepts both.
    """
    return base64.b64encode(leaf_cert[1]).decode()


@pytest.fixture
def settings(monkeypatch):
    """Settings pointed at a fake EJBCA, restored after each test.

    Modules hold their own reference to the object created at import time, so
    patching config.settings is what makes new values visible; the client reads
    it through properties for exactly this reason.
    """
    monkeypatch.setenv("EJBCA_URL", "https://ejbca.test.internal:8443")
    monkeypatch.setenv("EJBCA_CLIENT_CERT", "")
    monkeypatch.setenv("EJBCA_OAUTH_TOKEN", "")
    from app import config
    new = config.Settings.from_env()
    monkeypatch.setattr(config, "settings", new)
    return new


class FakeBackend:
    """Routes (method, path) to a canned (status, body). Records every call."""

    def __init__(self):
        self.routes: dict[tuple[str, str], tuple[int, str]] = {}
        self.calls: list[tuple[str, str, str | None]] = []

    def route(self, method: str, path: str, status: int = 200, body=None):
        payload = body if isinstance(body, str) or body is None else json.dumps(body)
        self.routes[(method.upper(), path)] = (status, payload or "")
        return self

    def _send(self, method, url, body, headers):
        path = url.split("ejbca-rest-api", 1)[-1]
        self.calls.append((method, path, body.decode() if body else None))
        key = (method, path.split("?")[0])
        if key in self.routes:
            return self.routes[key]
        return 404, json.dumps({"error_message": "not found"})


@pytest.fixture
def backend(settings, monkeypatch):
    fake = FakeBackend()
    from app.services import ejbca_client
    monkeypatch.setattr(ejbca_client.client, "_send", fake._send)
    return fake


@pytest.fixture
def call():
    """Invoke a registered MCP tool by name and return its envelope."""
    import asyncio

    from app.main import mcp

    def _call(name: str, **kwargs):
        result = asyncio.run(mcp.call_tool(name, kwargs))
        return result.structured_content

    return _call
