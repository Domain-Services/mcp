"""Certificate parsing: the stable model, and what must never be in it."""

import base64

import pytest

from app.services.certparse import CertParseError, describe


def test_describe_double_base64_as_search_returns_it(leaf_b64):
    """EJBCA's search double-encodes; one decode leaves ASCII "MIID…"."""
    model = describe(leaf_b64)
    assert model["serial_number"] == "1A2B3C4D"


def test_describe_line_wrapped_base64(leaf_b64_single):
    """EJBCA wraps the inner layer at 64 columns; strict b64 would reject it."""
    wrapped = "\n".join(leaf_b64_single[i:i + 64]
                        for i in range(0, len(leaf_b64_single), 64))
    assert describe(wrapped)["serial_number"] == "1A2B3C4D"


def test_describe_base64_der(leaf_b64_single):
    model = describe(leaf_b64_single)
    assert model["serial_number"] == "1A2B3C4D"          # uppercase hex, no 0x
    assert model["subject_dn"].startswith("CN=www.example.com")
    assert model["issuer_dn"] == "CN=ManagementCA,O=Example,C=SE"
    assert set(model["subject_alternative_names"]) == {"DNS:www.example.com",
                                                       "DNS:example.com"}
    assert model["expired"] is False and model["not_yet_valid"] is False
    assert 18 <= model["days_until_expiry"] <= 20
    assert model["key_algorithm"] == "RSA" and model["key_size"] == 2048
    assert len(model["sha256_fingerprint"]) == 64
    assert model["is_ca"] is False
    assert "pem" not in model


def test_describe_pem_and_ca_flag(ca_cert):
    from cryptography.hazmat.primitives import serialization
    pem = ca_cert[0].public_bytes(serialization.Encoding.PEM).decode()
    model = describe(pem, include_pem=True)
    assert model["is_ca"] is True
    assert model["pem"].startswith("-----BEGIN CERTIFICATE-----")


def test_never_returns_key_material(leaf_b64_single):
    model = describe(leaf_b64_single, include_pem=True)
    blob = repr(model)
    assert "PRIVATE KEY" not in blob
    for field in model:
        assert "private" not in field and "password" not in field


def test_garbage_is_a_clear_error():
    with pytest.raises(CertParseError):
        describe("not-a-certificate")
    with pytest.raises(CertParseError):
        describe(base64.b64encode(b"still not a certificate").decode())
    with pytest.raises(CertParseError):
        describe("")
