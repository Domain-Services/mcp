"""Parse ``openssl x509``/``pkcs7`` output into structured certificate metadata.

Public material only. ``ssl_certificate_key`` paths are reported as paths and
never opened — see ``app/services/ops.py::_NEVER_READ``.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

# OpenSSL 3.x prints "sha256 Fingerprint=..." (lower-case algorithm); 1.1.1
# printed "SHA256 Fingerprint=...". Match either, and capture the algorithm so a
# future build using a different digest is still readable rather than silently
# dropped.
_FIELD = re.compile(
    r"\A(?P<key>subject|issuer|notBefore|notAfter|serial|[A-Za-z0-9-]+ Fingerprint)"
    r"=(?P<value>.*)\Z"
)
_SAN_HEADER = re.compile(r"X509v3 Subject Alternative Name")


def _parse_openssl_date(value: str) -> str | None:
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"):
        try:
            return datetime.strptime(value.strip(), fmt).replace(tzinfo=timezone.utc).isoformat()
        except ValueError:
            continue
    return None


def parse_cert_info(text: str) -> tuple[dict, list[str]]:
    """Parse the output of the fixed ``cert_info`` operation.

    Returns (certificate, notes). Notes carry anything that could not be read,
    so a missing SAN list is visible rather than silently absent.
    """
    cert: dict = {
        "subject": None,
        "issuer": None,
        "not_before": None,
        "not_after": None,
        "serial": None,
        "sha256_fingerprint": None,
        "subject_alt_names": [],
        "is_ca": None,
        "key_usage": None,
    }
    notes: list[str] = []
    lines = text.splitlines()

    for index, line in enumerate(lines):
        stripped = line.strip()
        match = _FIELD.match(stripped)
        if match:
            key, value = match.group("key"), match.group("value").strip()
            if key == "subject":
                cert["subject"] = value
            elif key == "issuer":
                cert["issuer"] = value
            elif key == "notBefore":
                cert["not_before"] = _parse_openssl_date(value) or value
            elif key == "notAfter":
                cert["not_after"] = _parse_openssl_date(value) or value
            elif key == "serial":
                cert["serial"] = value
            elif key.lower().endswith("fingerprint"):
                cert["sha256_fingerprint"] = value
            continue
        if _SAN_HEADER.search(stripped):
            # The SAN values sit on the following line(s).
            for follow in lines[index + 1 : index + 4]:
                entries = [e.strip() for e in follow.split(",") if ":" in e]
                if entries:
                    cert["subject_alt_names"].extend(entries)
                    break
            continue
        if "CA:TRUE" in stripped:
            cert["is_ca"] = True
        elif "CA:FALSE" in stripped:
            cert["is_ca"] = False
        elif stripped.startswith("Digital Signature") or "Key Encipherment" in stripped:
            cert["key_usage"] = stripped

    if "unable to load certificate" in text.lower():
        notes.append("openssl could not load the file as a certificate")
    if not cert["subject"]:
        notes.append("subject could not be read from the openssl output")
    if not cert["subject_alt_names"]:
        notes.append("no subjectAltName extension found (or it could not be read)")

    cert["days_until_expiry"], expiry_note = _days_until(cert["not_after"])
    if expiry_note:
        notes.append(expiry_note)
    return cert, notes


def _days_until(not_after: str | None) -> tuple[int | None, str | None]:
    if not not_after:
        return None, "expiry could not be determined"
    try:
        expires = datetime.fromisoformat(not_after)
    except ValueError:
        return None, f"expiry {not_after!r} is not a parseable timestamp"
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    delta = expires - datetime.now(timezone.utc)
    return delta.days, None


def parse_chain(text: str) -> list[dict]:
    """Subject/issuer pairs from ``openssl pkcs7 -print_certs -noout``."""
    chain: list[dict] = []
    current: dict = {}
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("subject="):
            if current:
                chain.append(current)
            current = {"subject": stripped[len("subject=") :].strip()}
        elif stripped.startswith("issuer="):
            current["issuer"] = stripped[len("issuer=") :].strip()
    if current:
        chain.append(current)
    return chain
