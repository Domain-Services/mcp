"""Settings loading and the validation warnings that guard a bad deployment."""

import os

import pytest

from app import config


def _settings(monkeypatch, **env):
    """Build a Settings object from a clean environment plus *env*."""
    for key in list(os.environ):
        if key.startswith(("KEYCLOAK_", "BITBUCKET_", "GIT_TOKEN")):
            monkeypatch.delenv(key, raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    return config.Settings.from_env()


def test_https_is_enforced(monkeypatch):
    """A cleartext URL would put the client secret on the wire — fail closed."""
    with pytest.raises(ValueError, match="cleartext"):
        _settings(monkeypatch, KEYCLOAK_URL="http://rhbk.internal")


def test_warns_when_credentials_are_incomplete(monkeypatch):
    s = _settings(monkeypatch, KEYCLOAK_URL="https://rhbk.internal",
                  KEYCLOAK_CLIENT_ID="mcp-readonly")
    assert any("CLIENT_SECRET" in w for w in s._warnings)


def test_warns_when_tls_verification_is_off(monkeypatch):
    s = _settings(monkeypatch, KEYCLOAK_URL="https://rhbk.internal",
                  KEYCLOAK_VERIFY_TLS="false")
    assert any("identity is not verified" in w for w in s._warnings)


def test_warns_when_secret_reads_are_enabled(monkeypatch):
    s = _settings(monkeypatch, KEYCLOAK_URL="https://rhbk.internal",
                  KEYCLOAK_ALLOW_SECRET_READS="true")
    assert s.allow_secret_reads
    assert any("context and transcripts" in w for w in s._warnings)


def test_secret_reads_default_to_off(monkeypatch):
    assert _settings(monkeypatch, KEYCLOAK_URL="https://rhbk.internal").allow_secret_reads is False


def test_warns_on_partial_bitbucket_config(monkeypatch):
    s = _settings(monkeypatch, KEYCLOAK_URL="https://rhbk.internal",
                  BITBUCKET_BASE_URL="https://bb.internal")
    assert any("partially configured" in w for w in s._warnings)


def test_complete_bitbucket_config_is_quiet(monkeypatch):
    s = _settings(monkeypatch, KEYCLOAK_URL="https://rhbk.internal",
                  BITBUCKET_BASE_URL="https://bb.internal", BITBUCKET_PROJECT_KEY="IAM",
                  BITBUCKET_REPO_SLUG="kc", BITBUCKET_TOKEN="t")
    assert not any("partially configured" in w for w in s._warnings)


def test_csv_settings_are_parsed(monkeypatch):
    s = _settings(monkeypatch, KEYCLOAK_URL="https://rhbk.internal",
                  KEYCLOAK_PROTECTED_BRANCHES="main, release ,",
                  KEYCLOAK_ALLOWED_PR_TARGET_BRANCHES="main,develop")
    assert s.protected_branches == ("main", "release")
    assert s.allowed_pr_target_branches == ("main", "develop")


def test_dir_pattern_default_pluralises(monkeypatch):
    s = _settings(monkeypatch, KEYCLOAK_URL="https://rhbk.internal")
    assert s.tf_dir_pattern.format(resource_type="client_scope") == "client_scopes"


def test_trailing_slash_is_stripped_from_url(monkeypatch):
    s = _settings(monkeypatch, KEYCLOAK_URL="https://rhbk.internal/")
    assert s.keycloak_url == "https://rhbk.internal"


def test_mock_settings_fixture_points_at_temp_repo(mock_settings, temp_repo):
    """The shared fixture is what the service-level tests build on."""
    assert mock_settings.repo_path == temp_repo
    assert config.settings.repo_path == temp_repo
