"""Tool-level logic that does not need a live server: dispatch and templating."""

import json

import pytest

from app import config
from app.services.keycloak_client import KeycloakError
from app.services.template_service import TemplateError
from app.tools import keycloak_read, terraform


class FakeClient:
    """Stands in for the Admin API client; records what it was asked for."""

    def __init__(self, payload=None, error=None):
        self.payload, self.error = payload, error
        self.calls = []

    def get_path(self, path, params=None):
        self.calls.append((path, params))
        if self.error:
            raise self.error
        return self.payload


@pytest.fixture
def fake_client(monkeypatch):
    def _install(payload=None, error=None):
        fc = FakeClient(payload, error)
        monkeypatch.setattr(keycloak_read, "client", fc)
        return fc
    return _install


# ------------------------------------------------------------------- dispatch
def test_execute_builds_the_right_path_and_query(fake_client):
    fc = fake_client(payload=[{"id": "1"}])
    keycloak_read.execute("list_clients", {"realm": "corp", "clientId": "payments-api"})
    path, query = fc.calls[0]
    assert path == "/admin/realms/corp/clients"
    assert query["clientId"] == "payments-api"
    # A server-side bound is added: fetch one more than we will keep, so that
    # getting it back is how we learn more rows exist.
    assert query["max"] == config.settings.max_results + 1


def test_defaults_are_only_applied_where_the_endpoint_accepts_them(fake_client):
    fc = fake_client(payload=[])
    keycloak_read.execute("list_auth_flows", {"realm": "corp"})
    assert fc.calls[0][1] == {}, "list_auth_flows accepts neither max nor brief"


def test_brief_representation_is_defaulted_and_announced(fake_client):
    fc = fake_client(payload=[{"realm": "corp"}])
    _, trunc = keycloak_read.execute_meta("list_realms", {})
    assert fc.calls[0][1]["briefRepresentation"] == "true"
    assert trunc["brief"] is True
    assert "briefRepresentation=false" in trunc["hint"]


def test_an_explicit_choice_is_never_overridden(fake_client):
    fc = fake_client(payload=[{"id": "1"}])
    keycloak_read.execute("list_users",
                          {"realm": "corp", "briefRepresentation": "false", "max": 5})
    query = fc.calls[0][1]
    assert query["briefRepresentation"] == "false" and query["max"] == 5


def test_execute_suggests_alternatives_for_a_typo(fake_client):
    fake_client()
    with pytest.raises(KeycloakError, match="Did you mean"):
        keycloak_read.execute("list_clientz", {"realm": "corp"})


def test_execute_reports_missing_and_unknown_params(fake_client):
    fake_client()
    with pytest.raises(ValueError, match="requires: role_name"):
        keycloak_read.execute("get_realm_role", {"realm": "corp"})
    with pytest.raises(ValueError, match="does not accept: bogus"):
        keycloak_read.execute("list_clients", {"realm": "corp", "bogus": 1})


def test_execute_blocks_secret_endpoints_by_default(fake_client, monkeypatch):
    fake_client(payload={"value": "s3cr3t"})
    monkeypatch.setattr(config.settings, "allow_secret_reads", False)
    with pytest.raises(KeycloakError, match="credential material"):
        keycloak_read.execute("get_client_secret", {"realm": "corp", "client_uuid": "u"})


def test_execute_redacts_even_when_secret_reads_are_enabled(fake_client, monkeypatch):
    fake_client(payload={"type": "secret", "value": "s3cr3t"})
    monkeypatch.setattr(config.settings, "allow_secret_reads", True)
    out = keycloak_read.execute("get_client_secret", {"realm": "corp", "client_uuid": "u"})
    assert out["value"] == "***"


def test_execute_caps_result_lists(fake_client, monkeypatch):
    fake_client(payload=[{"id": i} for i in range(50)])
    monkeypatch.setattr(config.settings, "max_results", 10)
    assert len(keycloak_read.execute("list_clients", {"realm": "corp"})) == 10


# ------------------------------------------------------------------ templates
def test_available_types_lists_templates(mock_settings, templates):
    (templates / "identity_provider.tf.tmpl").write_text("{{ alias }}", encoding="utf-8")
    assert terraform.available_types() == ["client", "identity_provider"]


def test_resource_dir_follows_the_configured_pattern(mock_settings):
    assert terraform._resource_dir("client") == "clients"
    assert terraform._resource_dir("client_scope") == "client_scopes"


def test_read_template_names_the_available_types(mock_settings, templates):
    with pytest.raises(TemplateError, match="Available: client"):
        terraform._read_template("nope")


def test_read_template_rejects_a_traversal_resource_type(mock_settings, templates):
    with pytest.raises(TemplateError, match="lowercase letters"):
        terraform._read_template("../../etc/passwd")


def test_prepare_reports_a_bad_type_before_a_bad_name(mock_settings, templates):
    """Getting the resource type wrong is the more useful thing to be told."""
    with pytest.raises(TemplateError, match="No template for resource_type"):
        terraform._prepare("nope", "x", {})


def test_prepare_renders_to_the_expected_path(mock_settings, templates):
    rendered, rel, abs_path = terraform._prepare(
        "client", "payments-api", {"client_name": "payments-api", "realm": "corp"})
    assert rel == "clients/payments-api.tf"
    assert abs_path == mock_settings.repo_path / rel
    assert 'client_id = "payments-api"' in rendered


def test_prepare_rejects_an_unusable_name(mock_settings, templates):
    with pytest.raises(TemplateError, match="lowercase alphanumeric"):
        terraform._prepare("client", "Payments API",
                           {"client_name": "x", "realm": "corp"})


def test_content_on_branch_is_none_outside_a_repo(mock_settings):
    assert terraform._content_on_branch("clients/x.tf", "main") is None


# --------------------------------------------------- truncation contract (A1/A2)
def test_row_cap_reports_that_it_cut(fake_client, monkeypatch):
    fake_client(payload=[{"id": i} for i in range(50)])
    monkeypatch.setattr(config.settings, "max_results", 10)
    data, trunc = keycloak_read.execute_meta("list_clients", {"realm": "corp"})
    assert len(data) == 10
    assert trunc["truncated"] is True
    assert trunc["reason"] == "row_limit"
    assert trunc["returned"] == 10


def test_row_cap_says_how_to_get_the_next_page(fake_client, monkeypatch):
    fake_client(payload=[{"id": i} for i in range(50)])
    monkeypatch.setattr(config.settings, "max_results", 10)
    _, trunc = keycloak_read.execute_meta("list_clients", {"realm": "corp"})
    # The page size offered back is what the caller got, not our internal probe.
    assert trunc["next_params"] == {"first": 10, "max": 10}
    assert "page" in trunc["hint"]


def test_paging_hint_respects_an_existing_offset(fake_client, monkeypatch):
    fake_client(payload=[{"id": i} for i in range(50)])
    monkeypatch.setattr(config.settings, "max_results", 10)
    _, trunc = keycloak_read.execute_meta("list_clients", {"realm": "corp", "first": 40})
    assert trunc["next_params"]["first"] == 50


def test_operations_without_paging_get_an_honest_hint(fake_client, monkeypatch):
    fake_client(payload=[{"id": i} for i in range(50)])
    monkeypatch.setattr(config.settings, "max_results", 5)
    _, trunc = keycloak_read.execute_meta("list_auth_flows", {"realm": "corp"})
    assert "next_params" not in trunc
    assert "neither paging" in trunc["hint"]


def test_byte_cap_bites_before_the_row_cap(fake_client, monkeypatch):
    """15 rows can be 16 kB: rows are a poor proxy for size."""
    fake_client(payload=[{"id": i, "blob": "x" * 2000} for i in range(50)])
    monkeypatch.setattr(config.settings, "max_results", 500)
    monkeypatch.setattr(config.settings, "max_response_bytes", 10_000)
    data, trunc = keycloak_read.execute_meta("list_clients", {"realm": "corp"})
    assert trunc["reason"] == "byte_limit"
    assert len(data) < 50
    assert len(json.dumps(data)) <= 10_000


def test_untruncated_responses_carry_no_notice(fake_client):
    """The common path must pay nothing for the contract."""
    fake_client(payload=[{"id": 1}])
    data, trunc = keycloak_read.execute_meta("list_clients", {"realm": "corp"})
    assert trunc is None
    assert keycloak_read._ok(data, trunc) == {"success": True, "data": [{"id": 1}]}


def test_oversized_single_object_is_flagged_not_cut(fake_client, monkeypatch):
    """Trimming a realm representation would corrupt it; say it is big instead."""
    fake_client(payload={"realm": "corp", "blob": "x" * 50_000})
    monkeypatch.setattr(config.settings, "max_response_bytes", 10_000)
    data, trunc = keycloak_read.execute_meta("get_realm", {"realm": "corp"})
    assert data["realm"] == "corp"
    assert trunc["truncated"] is False and trunc["oversized"] is True


# ------------------------------------------------------------ error codes (A3)
def test_error_envelope_carries_a_code_and_retryable(fake_client):
    fake_client(error=KeycloakError("Not found: /x", code="not_found"))
    out = keycloak_read._err(KeycloakError("Not found: /x", code="not_found"))
    assert out["error_code"] == "not_found"
    assert out["retryable"] is False


def test_transport_failures_are_marked_retryable():
    out = keycloak_read._err(KeycloakError("gateway down", code="unavailable"))
    assert out["error_code"] == "unavailable"
    assert out["retryable"] is True


def test_bad_params_are_classified_without_a_code():
    out = keycloak_read._err(ValueError("list_clients does not accept: bogus"))
    assert out["error_code"] == "invalid_params"
    assert out["retryable"] is False
