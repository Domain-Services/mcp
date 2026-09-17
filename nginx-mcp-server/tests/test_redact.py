"""Redaction coverage — and the gaps it honestly does not cover."""

from __future__ import annotations

import pytest

from app.core.redact import REDACTED, redact_structure_tracked, redact_text

SECRET = "s3cr3t-DUMMY-VALUE"


@pytest.mark.parametrize(
    "text",
    [
        f"proxy_pass http://user:{SECRET}@backend:8080;",
        f"Authorization: Bearer {SECRET}",
        f"proxy_set_header Authorization \"Bearer {SECRET}\";",
        f"GET /api?access_token={SECRET} HTTP/1.1",
        f"GET /api?a=1&api_key={SECRET}&b=2 HTTP/1.1",
        f"Set-Cookie: session={SECRET}; Path=/",
        f"    auth_token {SECRET};",
        f"    proxy_set_header X-Api-Key {SECRET};",
    ],
)
def test_secret_forms_are_redacted(text):
    scrubbed, changed = redact_text(text)
    assert changed is True
    assert SECRET not in scrubbed
    assert REDACTED in scrubbed


def test_jwt_is_redacted():
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r"
    scrubbed, changed = redact_text(f"cookie value {jwt} here")
    assert changed and jwt not in scrubbed


def test_private_key_body_is_redacted():
    pem = ("-----BEGIN PRIVATE KEY-----\n" + "MIIBVgIBADANBgkq" * 4 +
           "\n-----END PRIVATE KEY-----")
    scrubbed, changed = redact_text(pem)
    assert changed
    assert "MIIBVgIBADANBgkq" not in scrubbed
    assert "BEGIN PRIVATE KEY" in scrubbed  # the marker stays; the body does not


def test_url_userinfo_keeps_the_username():
    """The username is operational context; only the password is a secret."""
    scrubbed, _ = redact_text(f"proxy_pass https://svcuser:{SECRET}@api.example.com/;")
    assert "svcuser" in scrubbed and SECRET not in scrubbed


def test_configured_sensitive_query_params_are_honoured():
    scrubbed, changed = redact_text("/cb?tenant_key=abc123", ("tenant_key",))
    assert changed and "abc123" not in scrubbed


def test_default_params_do_not_redact_unrelated_values():
    scrubbed, changed = redact_text("/search?q=nginx&page=2")
    assert not changed and scrubbed == "/search?q=nginx&page=2"


def test_structure_redaction_by_key_name():
    out, changed = redact_structure_tracked(
        {"proxy_password": SECRET, "upstream": "10.0.0.1", "nested": {"api_key": SECRET}}
    )
    assert changed
    assert out["proxy_password"] == REDACTED
    assert out["nested"]["api_key"] == REDACTED
    assert out["upstream"] == "10.0.0.1"


def test_unchanged_text_reports_no_redaction():
    scrubbed, changed = redact_text("server_name www.example.com;")
    assert not changed and scrubbed == "server_name www.example.com;"


def test_empty_input_is_safe():
    assert redact_text("") == ("", False)


# ---------------------------------------------------------------------------
# Documented gaps. These assertions exist so the limitation stays true in the
# code and cannot quietly turn into an over-claim in the docs.
# ---------------------------------------------------------------------------

def test_gap_secret_with_no_naming_signal_is_not_caught():
    """A secret in a value with no name signal survives. This is documented."""
    scrubbed, changed = redact_text(f'    set $backend_cred "{SECRET}";')
    assert not changed and SECRET in scrubbed


def test_gap_secret_in_free_text_upstream_message_is_not_caught():
    scrubbed, _ = redact_text(f"upstream returned: login failed for admin/{SECRET}")
    assert SECRET in scrubbed
