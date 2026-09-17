"""Configuration validation and secret handling."""

import pytest

from app import config


def _settings(monkeypatch, **env):
    for key in ("EJBCA_URL", "EJBCA_CLIENT_CERT", "EJBCA_CLIENT_KEY",
                "EJBCA_CLIENT_KEY_PASSWORD", "EJBCA_OAUTH_TOKEN", "EJBCA_CA_BUNDLE",
                "EJBCA_VERIFY_TLS", "EJBCA_REST_BASE_PATH"):
        monkeypatch.delenv(key, raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    return config.Settings.from_env()


def test_cleartext_url_fails_closed(monkeypatch):
    with pytest.raises(ValueError, match="https"):
        _settings(monkeypatch, EJBCA_URL="http://ejbca.test:8080")


def test_missing_url_warns_instead_of_crashing(monkeypatch):
    s = _settings(monkeypatch)
    assert s.ejbca_url is None
    assert any("EJBCA_URL is not set" in w for w in s._warnings)


def test_no_credential_warns(monkeypatch):
    s = _settings(monkeypatch, EJBCA_URL="https://ejbca.test:8443")
    assert s.auth_mode == "none"
    assert any("EJBCA_CLIENT_CERT" in w for w in s._warnings)


def test_missing_cert_file_warns(monkeypatch):
    s = _settings(monkeypatch, EJBCA_URL="https://ejbca.test:8443",
                  EJBCA_CLIENT_CERT="/nope/admin.pem")
    assert s.auth_mode == "client_certificate"
    assert any("not a readable file" in w for w in s._warnings)


def test_disabled_tls_verification_warns(monkeypatch):
    s = _settings(monkeypatch, EJBCA_URL="https://ejbca.test:8443",
                  EJBCA_VERIFY_TLS="false")
    assert any("not verified" in w for w in s._warnings)


def test_rest_base_path_is_normalised(monkeypatch):
    s = _settings(monkeypatch, EJBCA_URL="https://ejbca.test:8443",
                  EJBCA_REST_BASE_PATH="proxy/ejbca-rest-api/")
    assert s.rest_base_path == "/proxy/ejbca-rest-api"


def test_secrets_never_appear_in_repr_or_log_summary(monkeypatch, caplog):
    s = _settings(monkeypatch, EJBCA_URL="https://ejbca.test:8443",
                  EJBCA_OAUTH_TOKEN="tok-SUPERSECRET",
                  EJBCA_CLIENT_KEY_PASSWORD="pw-SUPERSECRET")
    assert "SUPERSECRET" not in repr(s)
    with caplog.at_level("INFO"):
        s.log_summary()
    assert "SUPERSECRET" not in caplog.text
    assert "oauth_bearer" in caplog.text        # the mode is reported, not the token
