"""Certificate metadata parsing."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from app.services import certs

OPENSSL_OUTPUT = """subject=C = IL, O = Lab, CN = shop.example.com
issuer=C = IL, O = Lab CA, CN = Lab Intermediate CA
notBefore=Jan  1 00:00:00 2024 GMT
notAfter=Dec 31 23:59:59 2035 GMT
serial=04A7B3C2
sha256 Fingerprint=AA:BB:CC:DD:EE:FF:00:11
X509v3 Subject Alternative Name:
    DNS:shop.example.com, DNS:www.shop.example.com, IP Address:10.0.1.5
X509v3 Basic Constraints:
    CA:FALSE
"""

CHAIN_OUTPUT = """subject=C = IL, CN = shop.example.com
issuer=C = IL, CN = Lab Intermediate CA

subject=C = IL, CN = Lab Intermediate CA
issuer=C = IL, CN = Lab Root CA
"""


def test_certificate_fields():
    cert, notes = certs.parse_cert_info(OPENSSL_OUTPUT)
    assert cert["subject"].endswith("CN = shop.example.com")
    assert "Lab Intermediate CA" in cert["issuer"]
    assert cert["serial"] == "04A7B3C2"
    assert cert["sha256_fingerprint"] == "AA:BB:CC:DD:EE:FF:00:11"
    assert cert["is_ca"] is False
    assert notes == []


def test_openssl_3_lowercase_fingerprint_label():
    """OpenSSL 3.x prints "sha256 Fingerprint="; 1.1.1 printed "SHA256 ..."."""
    for label in ("sha256 Fingerprint", "SHA256 Fingerprint"):
        cert, _ = certs.parse_cert_info(f"subject=CN = x\n{label}=AA:BB\n")
        assert cert["sha256_fingerprint"] == "AA:BB"


def test_subject_alt_names():
    cert, _ = certs.parse_cert_info(OPENSSL_OUTPUT)
    assert "DNS:shop.example.com" in cert["subject_alt_names"]
    assert "IP Address:10.0.1.5" in cert["subject_alt_names"]


def test_validity_window_is_iso():
    cert, _ = certs.parse_cert_info(OPENSSL_OUTPUT)
    assert cert["not_before"].startswith("2024-01-01T00:00:00")
    assert cert["not_after"].startswith("2035-12-31T23:59:59")
    assert cert["days_until_expiry"] > 0


def test_expired_certificate_reports_negative_days():
    past = (datetime.now(timezone.utc) - timedelta(days=10)).strftime("%b %d %H:%M:%S %Y GMT")
    cert, _ = certs.parse_cert_info(f"subject=CN = old\nnotAfter={past}\n")
    assert cert["days_until_expiry"] < 0


def test_unreadable_output_is_reported_not_guessed():
    cert, notes = certs.parse_cert_info("unable to load certificate\n")
    assert cert["subject"] is None
    assert any("could not load" in n for n in notes)
    assert any("expiry could not be determined" in n for n in notes)


def test_missing_san_is_stated():
    _, notes = certs.parse_cert_info("subject=CN = x\nnotAfter=Dec 31 23:59:59 2035 GMT\n")
    assert any("subjectAltName" in n for n in notes)


def test_chain_parsing():
    chain = certs.parse_chain(CHAIN_OUTPUT)
    assert len(chain) == 2
    assert chain[0]["subject"].endswith("CN = shop.example.com")
    assert chain[1]["issuer"].endswith("CN = Lab Root CA")


def test_empty_chain_output():
    assert certs.parse_chain("") == []
