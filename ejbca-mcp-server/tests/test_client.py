"""EJBCA client: status mapping, transport failures, capability probing."""


import pytest

from app import config
from app.services.ejbca_client import EjbcaError, client


def test_unconfigured_is_a_config_error(monkeypatch):
    monkeypatch.setattr(config, "settings", config.Settings(ejbca_url=None))
    with pytest.raises(EjbcaError) as exc:
        client.get("/v1/ca")
    assert exc.value.code == "config"
    assert not exc.value.retryable


@pytest.mark.parametrize("status,code", [
    (401, "unauthorized"),
    (403, "forbidden"),
    (404, "not_found"),
    (405, "unsupported"),
    (501, "unsupported"),
    (400, "invalid_params"),
    (500, "unavailable"),
])
def test_status_mapping(backend, status, code):
    backend.route("GET", "/v1/ca", status, {"error_message": "x"})
    with pytest.raises(EjbcaError) as exc:
        client.get("/v1/ca")
    assert exc.value.code == code
    assert exc.value.retryable is (code in ("unavailable", "timeout"))


def test_timeout_is_not_reported_as_empty(backend, monkeypatch):
    def boom(*_a, **_k):
        raise TimeoutError()
    monkeypatch.setattr(client, "_send", boom)
    with pytest.raises(EjbcaError) as exc:
        client.get("/v1/ca")
    assert exc.value.code == "timeout" and exc.value.retryable


def test_transport_error_retries_once_then_fails(backend, monkeypatch):
    attempts = []

    def boom(*_a, **_k):
        attempts.append(1)
        raise OSError("connection reset")
    monkeypatch.setattr(client, "_send", boom)
    with pytest.raises(EjbcaError) as exc:
        client.get("/v1/ca")
    assert exc.value.code == "unavailable"
    assert len(attempts) == 2


def test_only_read_methods_are_possible(backend):
    for method in ("PUT", "DELETE", "PATCH"):
        with pytest.raises(EjbcaError) as exc:
            client.request(method, "/v1/certificate/x/y/revoke")
        assert exc.value.code == "invalid_params"


def test_non_json_body_is_returned_verbatim(backend):
    backend.route("GET", "/v1/ca/X/certificate/download", 200,
                  "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----")
    assert client.get("/v1/ca/X/certificate/download").startswith("-----BEGIN")


def test_resource_status_reports_rather_than_raises(backend):
    backend.route("GET", "/v1/ca/status", 200,
                  {"status": "OK", "version": "1.0", "revision": "EJBCA 9.0.0 Community"})
    ok = client.resource_status("v1/ca")
    assert ok["available"] and ok["revision"] == "EJBCA 9.0.0 Community"

    missing = client.resource_status("v1/certificate")     # unrouted -> 404
    assert missing["available"] is False and missing["reason"] == "not_found"


def test_query_params_drop_none_and_are_encoded(backend):
    backend.route("GET", "/v1/certificate/expire", 200, {"certificates": []})
    client.get("/v1/certificate/expire", {"days": 30, "offset": None})
    _, path, _ = backend.calls[-1]
    assert path == "/v1/certificate/expire?days=30"
