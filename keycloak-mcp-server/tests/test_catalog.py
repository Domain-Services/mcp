"""The read-operation catalog: shape, read-only-ness, and redaction."""

import pytest

from app.catalog import CATEGORIES, ENDPOINTS, SECRET_ENDPOINTS, redact


def test_catalog_shape():
    assert len(ENDPOINTS) == 148
    assert len(CATEGORIES) == 19
    assert sum(len(v) for v in CATEGORIES.values()) == len(ENDPOINTS)


def test_catalog_is_read_only():
    """Every path must be a plain Admin API GET target — no write smuggled in."""
    assert all(e.path.startswith("/admin/realms") for e in ENDPOINTS.values())


def test_secret_endpoints_are_real_operations():
    assert set(ENDPOINTS) >= SECRET_ENDPOINTS


def test_query_params_use_wire_names():
    """Keycloak query params are camelCase; a snake_case name is silently ignored.

    This caught three broken token-preview endpoints inherited from the upstream
    table (user_id where Keycloak expects userId).
    """
    offenders = [(e.name, p["name"]) for e in ENDPOINTS.values()
                 for p in e.query_params if "_" in p["name"]]
    assert offenders == []


def test_build_resolves_path_and_query():
    e = ENDPOINTS["list_clients"]
    path, query = e.build({"realm": "corp", "clientId": "payments-api"})
    assert path == "/admin/realms/corp/clients"
    assert query == {"clientId": "payments-api"}


def test_build_rejects_missing_and_unknown_params():
    e = ENDPOINTS["get_realm_role"]
    with pytest.raises(ValueError, match="requires: role_name"):
        e.build({"realm": "corp"})
    with pytest.raises(ValueError, match="does not accept: bogus"):
        e.build({"realm": "corp", "role_name": "x", "bogus": 1})


# ------------------------------------------------------------------- redaction
def test_redact_scrubs_credentials_at_any_depth():
    out = redact({"clientId": "a", "secret": "s3cr3t",
                  "items": [{"value": "priv", "name": "keep"}],
                  "nested": {"credentials": [{"value": "x"}]}})
    assert out["clientId"] == "a"
    assert out["secret"] == "***"
    assert out["items"][0]["value"] == "***"
    assert out["items"][0]["name"] == "keep"
    assert out["nested"]["credentials"] == "***"


def test_redact_leaves_empty_values_alone():
    assert redact({"secret": None, "value": ""}) == {"secret": None, "value": ""}


# ------------------------------------------------------- listing size (D1)
def test_summary_omits_parameter_lists_by_default():
    """A listing is for choosing an operation, not for calling it."""
    row = ENDPOINTS["list_clients"].summary()
    assert "required_params" not in row and "optional_params" not in row
    assert row["operation"] == "list_clients" and row["description"]


def test_summary_includes_parameters_on_request():
    row = ENDPOINTS["get_realm_role"].summary(detail=True)
    assert "role_name" in row["required_params"]


def test_summary_can_drop_the_redundant_category():
    assert "category" not in ENDPOINTS["list_clients"].summary(with_category=False)
    assert ENDPOINTS["list_clients"].summary()["category"] == "clients"


def test_secret_bearing_is_flagged_but_only_when_true():
    assert ENDPOINTS["get_client_secret"].summary()["secret_bearing"] is True
    assert "secret_bearing" not in ENDPOINTS["list_clients"].summary()


def test_a_category_listing_stays_under_a_sane_budget():
    """Regression guard: this was ~900-1150 tokens per category."""
    import json
    for category in ("roles", "clients", "scope_mappings"):
        rows = [e.summary(with_category=False)
                for e in ENDPOINTS.values() if e.category == category]
        tokens = (len(json.dumps(rows, separators=(",", ":"))) + 3) // 4
        assert tokens < 700, f"{category} listing is {tokens} tokens"
