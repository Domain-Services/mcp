"""Pytest fixtures for the Keycloak MCP server tests."""

import tempfile
from pathlib import Path

import pytest


@pytest.fixture
def temp_repo():
    """A temporary directory standing in for the Terraform checkout."""
    with tempfile.TemporaryDirectory() as tmpdir:
        yield Path(tmpdir)


@pytest.fixture
def mock_settings(temp_repo, monkeypatch):
    """Settings pointed at a temporary repo, restored after each test.

    Modules hold their own reference to the object created at import time, so
    patching ``config.settings`` is what makes the new values visible; the
    services read it through properties for exactly this reason.
    """
    monkeypatch.setenv("KEYCLOAK_URL", "https://rhbk.test.internal")
    monkeypatch.setenv("KEYCLOAK_TF_REPO_PATH", str(temp_repo))
    monkeypatch.setenv("KEYCLOAK_TF_REPO_URL", "https://bitbucket.test/scm/iam/kc.git")

    from app import config
    new_settings = config.Settings.from_env()
    monkeypatch.setattr(config, "settings", new_settings)
    yield new_settings


@pytest.fixture
def templates(temp_repo):
    """A minimal template tree, as the Terraform repo would provide."""
    tdir = temp_repo / "templates"
    tdir.mkdir(parents=True, exist_ok=True)
    (tdir / "client.tf.tmpl").write_text(
        'resource "keycloak_openid_client" "{{ client_name }}" {\n'
        '  realm_id  = "{{ realm }}"\n'
        '  client_id = "{{ client_name }}"\n}\n',
        encoding="utf-8",
    )
    return tdir
