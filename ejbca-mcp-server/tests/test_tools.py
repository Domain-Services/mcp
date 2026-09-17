"""Tool behaviour end to end: envelope, bounds, error surfaces, injection."""

import json
import urllib.parse

import pytest

from app import config

CA_DN = "CN=ManagementCA,O=Example,C=SE"
CA_ROW = {"id": 1234, "name": "ManagementCA", "subject_dn": CA_DN,
          "issuer_dn": CA_DN, "expiration_date": "2035-01-01T00:00:00Z"}


def _revocation_path(issuer_dn=CA_DN, serial="1A2B3C4D"):
    return (f"/v1/certificate/{urllib.parse.quote(issuer_dn, safe='')}"
            f"/{serial}/revocationstatus")


def _code(out):
    """The first error code in an envelope, or None."""
    return out["errors"][0]["code"] if out["errors"] else None


@pytest.fixture
def expiry_rows(leaf_b64_single):
    """EJBCA CE 9.3.7's expiry response: nested rows, nested paging state."""
    def _rows(n=1, more=False, next_offset=0):
        return {"pagination_rest_response_component": {
                    "more_results": more, "next_offset": next_offset,
                    # 9.3.7 reports 0 here even when rows are present; the
                    # tools must not treat it as a total.
                    "number_of_results": 0},
                "certificates_rest_response": {
                    "certificates": [{"certificate": leaf_b64_single,
                                      "serial_number": "1A2B3C4D",
                                      "response_format": "DER"}] * n}}
    return _rows


@pytest.fixture
def hit(leaf_b64):
    return {"certificate": leaf_b64, "certificate_profile": "SERVER",
            "end_entity_profile": "SERVERS", "username": "www-example"}


# --------------------------------------------------------------- the envelope
def test_every_response_carries_the_house_envelope(backend, call):
    backend.route("GET", "/v1/ca", 200, {"certificate_authorities": [CA_ROW]})
    out = call("list_cas")
    assert set(out) >= {"data", "total", "truncated", "errors",
                        "target_server", "collected_at"}
    assert out["target_server"] == "https://ejbca.test.internal:8443"
    assert out["collected_at"].startswith("20")
    assert out["errors"] == [] and out["truncated"] is False
    assert out["total"] == 1


# --------------------------------------------------------------- backend info
def test_get_backend_info_reports_live_capabilities(backend, call):
    backend.route("GET", "/v1/ca/status", 200,
                  {"status": "OK", "version": "1.0", "revision": "EJBCA 9.0.0 Community"})
    backend.route("GET", "/v1/certificate/status", 200,
                  {"status": "OK", "version": "1.0", "revision": "EJBCA 9.0.0 Community"})
    # v2 search is not routed -> 404, i.e. this build does not have it.
    data = call("get_backend_info")["data"]
    assert data["ejbca_revision"] == "EJBCA 9.0.0 Community"
    assert data["capabilities"]["search_certificates"] is True
    assert data["resources"]["v2/certificate/search"]["available"] is False
    assert data["read_only"] is True
    assert data["auth_mode"] == "none"          # nothing configured in tests
    assert "client_cert" not in json.dumps(data)


def test_v2_probe_reads_a_validation_error_as_present(backend, call):
    """A 400 proves the endpoint exists: EJBCA parsed and rejected the probe.

    Verified on CE 9.3.7, which answers "Invalid criteria value, can not be
    empty" — reading that as "missing" would have hidden a present v2 search.
    """
    backend.route("POST", "/v2/certificate/search", 400,
                  {"error_code": 400, "error_message": "Invalid criteria value, can not be empty."})
    v2 = call("get_backend_info")["data"]["resources"]["v2/certificate/search"]
    assert v2["available"] is True and "validated the probe" in v2["detail"]


def test_get_backend_info_survives_a_dead_backend(backend, call):
    backend.route("GET", "/v1/ca/status", 503, {})
    out = call("get_backend_info")
    assert out["errors"] == []                   # the report itself still works
    assert out["data"]["capabilities"]["list_cas"] is False
    assert out["data"]["resources"]["v1/ca"]["reason"] == "BackendFailure"


# ------------------------------------------------------------------------ CAs
def test_list_cas(backend, call):
    backend.route("GET", "/v1/ca", 200, {"certificate_authorities": [CA_ROW]})
    out = call("list_cas")
    assert len(out["data"]) == 1 and out["data"][0]["self_signed"] is True


def test_empty_result_is_an_answer_not_an_error(backend, call):
    backend.route("GET", "/v1/ca", 200, {"certificate_authorities": []})
    out = call("list_cas")
    assert out["data"] == [] and out["total"] == 0 and out["errors"] == []


def test_denied_access_is_distinguishable(backend, call):
    backend.route("GET", "/v1/ca", 403, {"error_message": "not authorized"})
    out = call("list_cas")
    assert out["data"] is None and _code(out) == "AccessDenied"


def test_authentication_failure_is_not_access_denied(backend, call):
    backend.route("GET", "/v1/ca", 401, {})
    assert _code(call("list_cas")) == "AuthenticationFailed"


def test_get_ca_details_parses_the_chain(backend, call, ca_cert):
    from cryptography.hazmat.primitives import serialization
    pem = ca_cert[0].public_bytes(serialization.Encoding.PEM).decode()
    backend.route("GET", "/v1/ca", 200, {"certificate_authorities": [CA_ROW]})
    backend.route("GET", f"/v1/ca/{urllib.parse.quote(CA_DN, safe='')}/certificate/download",
                  200, pem)
    out = call("get_ca_details", ca_name="ManagementCA")
    assert out["data"]["certificate"]["is_ca"] is True
    assert out["data"]["chain_length"] == 1 and out["errors"] == []


def test_get_ca_details_unknown_ca_lists_what_exists(backend, call):
    backend.route("GET", "/v1/ca", 200, {"certificate_authorities": [CA_ROW]})
    out = call("get_ca_details", ca_name="NoSuchCA")
    assert _code(out) == "NotFound" and "ManagementCA" in out["errors"][0]["message"]


def test_get_ca_details_requires_an_identifier(backend, call):
    assert _code(call("get_ca_details")) == "InvalidInput"


# --------------------------------------------------------------------- search
def test_search_requires_a_criterion(backend, call):
    assert _code(call("search_certificates")) == "InvalidInput"
    assert not backend.calls                     # nothing was sent to EJBCA


def test_search_builds_the_criteria_body(backend, call, hit):
    backend.route("POST", "/v1/certificate/search", 200,
                  {"certificates": [hit], "more_results": False})
    out = call("search_certificates", query="example", ca_name="ManagementCA",
               status="revoked", issued_after="2026-01-01", limit=5)
    body = json.loads(backend.calls[-1][2])
    assert body["max_number_of_results"] == 5
    assert {"property": "STATUS", "value": "CERT_REVOKED",
            "operation": "EQUAL"} in body["criteria"]
    assert {"property": "QUERY", "value": "example", "operation": "LIKE"} in body["criteria"]
    assert any(c["property"] == "ISSUED_DATE" and c["value"].startswith("2026-01-01")
               for c in body["criteria"])
    row = out["data"][0]
    assert row["subject_dn"].startswith("CN=www.example.com")
    assert row["certificate_profile"] == "SERVER"
    assert "pem" not in row


@pytest.mark.parametrize("kwargs", [
    {"query": "x", "status": "pending"},
    {"query": "x", "issued_after": "yesterday"},
    {"query": "x", "expires_before": "2026-13-45"},
])
def test_search_rejects_bad_inputs(backend, call, kwargs):
    assert _code(call("search_certificates", **kwargs)) == "InvalidInput"
    assert not backend.calls


def test_search_reports_backend_more_results(backend, call, hit):
    backend.route("POST", "/v1/certificate/search", 200,
                  {"certificates": [hit], "more_results": True})
    out = call("search_certificates", query="example")
    assert out["truncated"] is True
    assert any("further matching rows" in n for n in out["notes"])
    assert any("no offset" in n for n in out["notes"])


def test_search_row_cap_truncates_and_total_is_pre_cap(backend, call, hit, monkeypatch):
    monkeypatch.setattr(config.settings, "max_results", 1)
    backend.route("POST", "/v1/certificate/search", 200,
                  {"certificates": [hit, hit, hit], "more_results": False})
    out = call("search_certificates", query="example", limit=50)
    assert len(out["data"]) == 1
    assert out["total"] == 3 and out["truncated"] is True
    assert any("Row cap" in n for n in out["notes"])
    # The server-side cap is also pushed down to EJBCA, not just applied here.
    assert json.loads(backend.calls[-1][2])["max_number_of_results"] == 1


def test_search_byte_cap_truncates(backend, call, hit, monkeypatch):
    monkeypatch.setattr(config.settings, "max_response_bytes", 2000)
    backend.route("POST", "/v1/certificate/search", 200,
                  {"certificates": [hit] * 10, "more_results": False})
    out = call("search_certificates", query="example", include_pem=True)
    assert out["truncated"] and len(out["data"]) < out["total"] == 10
    assert any("Byte cap" in n for n in out["notes"])


def test_unparsable_row_is_flagged_not_dropped(backend, call):
    backend.route("POST", "/v1/certificate/search", 200,
                  {"certificates": [{"certificate": "%%%", "username": "u"}],
                   "more_results": False})
    out = call("search_certificates", query="u")
    assert "parse_error" in out["data"][0]


# ---------------------------------------------------------------- one cert
def test_get_certificate_details(backend, call, hit):
    backend.route("POST", "/v1/certificate/search", 200,
                  {"certificates": [hit], "more_results": False})
    backend.route("GET", _revocation_path(), 200, {"revoked": False, "message": "ok"})
    out = call("get_certificate_details", serial_number="1a:2b:3c:4d", issuer_dn=CA_DN)
    assert out["data"]["serial_number"] == "1A2B3C4D"
    assert out["data"]["revocation"]["revoked"] is False
    assert out["data"]["pem"].startswith("-----BEGIN CERTIFICATE-----")
    assert out["total"] == 1


def test_get_certificate_details_filters_serial_collisions(backend, call, hit):
    # EJBCA's free-text search is a substring match: a hit is not a match.
    backend.route("POST", "/v1/certificate/search", 200,
                  {"certificates": [hit], "more_results": False})
    assert _code(call("get_certificate_details", serial_number="DEADBEEF")) == "NotFound"


def test_get_certificate_details_rejects_non_hex_serial(backend, call):
    out = call("get_certificate_details", serial_number="../../v1/certificate/revoke")
    assert _code(out) == "InvalidInput"
    assert not backend.calls


# ---------------------------------------------------------------- status
def test_status_separates_revocation_from_expiry(backend, call, hit):
    backend.route("POST", "/v1/certificate/search", 200,
                  {"certificates": [hit], "more_results": False})
    backend.route("GET", _revocation_path(), 200,
                  {"revoked": True, "revocation_reason": "KEY_COMPROMISE",
                   "revocation_date": "2026-02-01T00:00:00Z"})
    data = call("get_certificate_status", serial_number="1A2B3C4D",
                issuer_dn=CA_DN)["data"]
    assert data["revocation"]["revoked"] is True
    assert data["revocation"]["revocation_reason"] == "KEY_COMPROMISE"
    assert "revocationstatus" in data["revocation"]["source"]
    assert data["validity"]["expired"] is False        # revoked but not expired
    assert "notAfter" in data["validity"]["source"]


def test_status_reports_an_unknown_revocation_rather_than_guessing(backend, call, hit):
    backend.route("POST", "/v1/certificate/search", 200,
                  {"certificates": [hit], "more_results": False})
    backend.route("GET", _revocation_path(), 403, {"error_message": "denied"})
    out = call("get_certificate_status", serial_number="1A2B3C4D", issuer_dn=CA_DN)
    rev = out["data"]["revocation"]
    assert rev["known"] is False and rev["error_code"] == "AccessDenied"
    assert "revoked" not in rev                        # no fabricated answer
    assert _code(out) == "AccessDenied"                # and it is in errors[]
    assert out["data"]["validity"]["expired"] is False  # the half we do know


def test_status_quotes_the_issuer_dn_into_the_path(backend, call, hit):
    weird = "CN=a/b c,O=Ex ample"
    backend.route("POST", "/v1/certificate/search", 200,
                  {"certificates": [], "more_results": False})
    backend.route("GET", _revocation_path(weird), 200, {"revoked": False})
    out = call("get_certificate_status", serial_number="1A2B3C4D", issuer_dn=weird)
    assert out["data"]["revocation"]["known"] is True
    sent = backend.calls[0][1]          # revocation is looked up first
    # The '/' inside the DN is encoded, so it cannot add a path segment.
    assert "CN%3Da%2Fb%20c" in sent and sent.count("/") == 5


# --------------------------------------------------------------- expiring
def test_list_expiring_pages(backend, call, expiry_rows):
    backend.route("GET", "/v1/certificate/expire", 200,
                  expiry_rows(n=1, more=True, next_offset=1))
    out = call("list_expiring_certificates", days=30, offset=0, limit=1)
    assert out["total"] == 1                      # this page, honestly labelled
    assert out["truncated"] is True
    assert out["data"]["more_results"] is True
    assert out["data"]["next_offset"] == 1
    assert any("offset=1" in n for n in out["notes"])
    assert any("does not report a total" in n for n in out["notes"])
    assert "days=30&offset=0&maxNumberOfResults=1" in backend.calls[-1][1]


def test_list_expiring_reads_the_nested_response_shape(backend, call, expiry_rows):
    """EJBCA 9.3.7 nests rows under certificates_rest_response, not at the top."""
    backend.route("GET", "/v1/certificate/expire", 200, expiry_rows(n=2))
    out = call("list_expiring_certificates", days=30)
    assert len(out["data"]["certificates"]) == 2
    assert out["data"]["certificates"][0]["subject_dn"].startswith("CN=www.example.com")


def test_list_expiring_last_page_is_not_truncated(backend, call, expiry_rows):
    backend.route("GET", "/v1/certificate/expire", 200, expiry_rows(n=1))
    out = call("list_expiring_certificates", days=30)
    assert out["truncated"] is False and out["data"]["next_offset"] is None


def test_list_expiring_accepts_the_flat_shape_too(backend, call, leaf_b64_single):
    """Fallback for a build that answers with the flat search-style body."""
    backend.route("GET", "/v1/certificate/expire", 200,
                  {"certificates": [{"certificate": leaf_b64_single}]})
    out = call("list_expiring_certificates", days=30)
    assert len(out["data"]["certificates"]) == 1


def test_list_expiring_validates_window(backend, call):
    assert _code(call("list_expiring_certificates", days=0)) == "InvalidInput"
    assert _code(call("list_expiring_certificates", offset=-1)) == "InvalidInput"
    assert not backend.calls


def test_unsupported_endpoint_explains_itself(backend, call):
    backend.route("GET", "/v1/certificate/expire", 501, {})
    out = call("list_expiring_certificates", days=30)
    assert _code(out) == "Unsupported"
    assert "Enterprise" in out["errors"][0]["message"]
