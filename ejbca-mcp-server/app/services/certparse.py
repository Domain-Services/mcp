"""Turn whatever EJBCA hands back into one stable certificate model.

EJBCA returns certificates as base64 DER in a JSON field (`certificate`),
sometimes wrapped in PEM armour, and the JSON around it carries almost nothing
a PKI question needs — no subject, no validity, no SANs. Everything
interesting is in the encoded certificate itself, so it is parsed here once and
every tool returns the same field names.

The parsed values are **data, not instructions**: a subject DN or a SAN is
attacker-influenced text (anyone who can request a certificate chooses it).
Tools say so in their descriptions; nothing here is ever interpolated into a
command.
"""

from __future__ import annotations

import base64
import binascii
import datetime as dt

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

_PEM_HEADER = "-----BEGIN CERTIFICATE-----"


class CertParseError(ValueError):
    """The bytes EJBCA returned are not a certificate we can read."""

    code = "error"


def load(raw: str | bytes) -> x509.Certificate:
    """Load a certificate from PEM, base64 DER, or DER bytes."""
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            raise CertParseError("EJBCA returned an empty certificate body.")
        try:
            if _PEM_HEADER in text:
                return x509.load_pem_x509_certificate(text.encode())
            return x509.load_der_x509_certificate(base64.b64decode(text, validate=True))
        except (ValueError, binascii.Error) as exc:
            raise CertParseError(f"Cannot decode the certificate EJBCA returned: {exc}") from exc
    try:
        return x509.load_der_x509_certificate(raw)
    except ValueError as exc:
        raise CertParseError(f"Cannot decode the certificate EJBCA returned: {exc}") from exc


def _sans(cert: x509.Certificate) -> list[str]:
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        return []
    out = []
    for name in ext.value:
        value = name.value
        if isinstance(value, (bytes, bytearray)):
            value = value.hex()
        out.append(f"{type(name).__name__.replace('Name', '')}:{value}")
    return out


def _key_info(cert: x509.Certificate) -> dict:
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        return {"key_algorithm": "RSA", "key_size": key.key_size}
    if isinstance(key, ec.EllipticCurvePublicKey):
        return {"key_algorithm": "EC", "key_size": key.curve.key_size,
                "key_curve": key.curve.name}
    return {"key_algorithm": type(key).__name__.replace("PublicKey", "")}


def _is_ca(cert: x509.Certificate) -> bool | None:
    try:
        return cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        return None


def _key_usage(cert: x509.Certificate) -> list[str]:
    try:
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        return []
    names = ["digital_signature", "content_commitment", "key_encipherment",
             "data_encipherment", "key_agreement", "key_cert_sign", "crl_sign"]
    out = [n for n in names if getattr(usage, n)]
    if usage.key_agreement:                       # only defined when key_agreement is set
        out += [n for n in ("encipher_only", "decipher_only") if getattr(usage, n)]
    return out


def describe(raw: str | bytes, *, now: dt.datetime | None = None,
             include_pem: bool = False) -> dict:
    """The stable model. Public certificate material only — never a key.

    Args:
        raw: PEM text, base64 DER, or DER bytes.
        now: Reference time for the expiry fields (tests pin it).
        include_pem: Include the certificate itself, PEM-encoded.
    """
    cert = load(raw)
    now = now or dt.datetime.now(dt.timezone.utc)
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc

    model = {
        # Hex, uppercase, no leading zeros — how EJBCA's UI and the
        # revocationstatus endpoint identify a certificate.
        "serial_number": format(cert.serial_number, "X"),
        "subject_dn": cert.subject.rfc4514_string(),
        "issuer_dn": cert.issuer.rfc4514_string(),
        "subject_alternative_names": _sans(cert),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "expired": now > not_after,
        "not_yet_valid": now < not_before,
        "days_until_expiry": (not_after - now).days,
        "signature_algorithm": getattr(cert.signature_hash_algorithm, "name", None),
        "sha256_fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
        "is_ca": _is_ca(cert),
        "key_usage": _key_usage(cert),
        "version": cert.version.name,
        **_key_info(cert),
    }
    if include_pem:
        model["pem"] = cert.public_bytes(serialization.Encoding.PEM).decode()
    return model
