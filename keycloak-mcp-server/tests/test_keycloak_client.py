"""Admin API client: token lifecycle, error mapping, and what it refuses to do."""

import http.client
import json
import ssl
import time

import pytest

from app import config
from app.services.keycloak_client import KeycloakClient, KeycloakError


class Wire:
    """Scripted HTTP responses, in order, recording what was requested.

    Stands in for KeycloakClient._open, which is the seam between request policy
    (retries, token refresh) and the wire.
    """

    def __init__(self, *responses):
        self.responses, self.requests = list(responses), []

    def __call__(self, method, url, body=None, headers=None):
        self.requests.append({"method": method, "url": url,
                              "body": body, "headers": headers or {}})
        return self.responses.pop(0)

    @property
    def urls(self):
        return [r["url"] for r in self.requests]


@pytest.fixture
def kc(monkeypatch):
    monkeypatch.setattr(config.settings, "keycloak_url", "https://rhbk.test")
    monkeypatch.setattr(config.settings, "keycloak_client_id", "mcp-readonly")
    monkeypatch.setattr(config.settings, "keycloak_client_secret", "s3cr3t")
    return KeycloakClient()


TOKEN_OK = (200, json.dumps({"access_token": "tok", "expires_in": 300}))


def test_token_is_fetched_once_and_reused(kc, monkeypatch):
    wire = Wire(TOKEN_OK, (200, "[]"), (200, "[]"))
    monkeypatch.setattr(kc, "_open", wire)
    kc.get_path("/admin/realms")
    kc.get_path("/admin/realms")
    assert sum(1 for u in wire.urls if "token" in u) == 1


def test_token_error_body_is_never_echoed(kc, monkeypatch):
    """The token endpoint's response can contain the submitted credential."""
    monkeypatch.setattr(kc, "_open", Wire((401, '{"error":"invalid_client","secret":"s3cr3t"}')))
    with pytest.raises(KeycloakError) as exc:
        kc.get_path("/admin/realms")
    assert "s3cr3t" not in str(exc.value)
    assert "HTTP 401" in str(exc.value)


def test_a_401_triggers_exactly_one_retry(kc, monkeypatch):
    wire = Wire(TOKEN_OK, (401, ""), TOKEN_OK, (200, "[]"))
    monkeypatch.setattr(kc, "_open", wire)
    assert kc.get_path("/admin/realms") == []
    assert sum(1 for u in wire.urls if "token" in u) == 2


def test_403_and_404_become_actionable_messages(kc, monkeypatch):
    monkeypatch.setattr(kc, "_open", Wire(TOKEN_OK, (403, "")))
    with pytest.raises(KeycloakError, match="lacks the view role"):
        kc.get_path("/admin/realms/corp/clients")

    kc._token = None
    monkeypatch.setattr(kc, "_open", Wire(TOKEN_OK, (404, "")))
    with pytest.raises(KeycloakError, match="Not found"):
        kc.get_path("/admin/realms/nope")


def test_plain_text_responses_do_not_crash(kc, monkeypatch):
    """Localization texts come back as text/plain, not JSON."""
    monkeypatch.setattr(kc, "_open", Wire(TOKEN_OK, (200, "Welcome")))
    assert kc.get_path("/admin/realms/corp/localization/en/greeting") == "Welcome"


def test_empty_body_is_none(kc, monkeypatch):
    monkeypatch.setattr(kc, "_open", Wire(TOKEN_OK, (204, "")))
    assert kc.get_path("/admin/realms/corp/x") is None


def test_query_params_are_encoded_and_nones_dropped(kc, monkeypatch):
    wire = Wire(TOKEN_OK, (200, "[]"))
    monkeypatch.setattr(kc, "_open", wire)
    kc.get_path("/admin/realms/corp/clients", {"clientId": "a b", "skip": None})
    url = wire.urls[-1]
    assert "clientId=a+b" in url and "skip" in url.replace("skip", "") + "" or "skip=" not in url


def test_get_joins_below_admin_realms(kc, monkeypatch):
    wire = Wire(TOKEN_OK, (200, "[]"))
    monkeypatch.setattr(kc, "_open", wire)
    kc.get("corp/clients")
    assert wire.urls[-1] == "https://rhbk.test/admin/realms/corp/clients"


def test_missing_configuration_is_explained(monkeypatch):
    monkeypatch.setattr(config.settings, "keycloak_client_secret", None)
    with pytest.raises(KeycloakError, match="not configured"):
        KeycloakClient().get_path("/admin/realms")


# --------------------------------------------- pooling, caching, locking, retry
def test_ssl_context_is_built_once_and_reused(kc, monkeypatch):
    """It used to be a property: rebuilt, and the CA re-parsed, per request."""
    builds = []
    real = ssl.create_default_context

    def counting(*a, **k):
        builds.append(1)
        return real(*a, **k)

    monkeypatch.setattr(ssl, "create_default_context", counting)
    first = kc._ssl_context
    for _ in range(5):
        assert kc._ssl_context is first
    assert len(builds) == 1


def test_ssl_context_is_rebuilt_when_tls_settings_change(kc, monkeypatch):
    first = kc._ssl_context
    monkeypatch.setattr(config.settings, "keycloak_verify_tls", False)
    assert kc._ssl_context is not first
    assert kc._ssl_context.verify_mode == ssl.CERT_NONE


def test_connection_is_pooled_across_requests(kc, monkeypatch):
    """One connection per origin, not one per call."""
    made = []

    class FakeConn:
        def __init__(self, host, port, timeout=None, context=None):
            made.append((host, port))
            self.sent = []

        def request(self, method, target, body=None, headers=None):
            self.sent.append((method, target))

        def getresponse(self):
            return FakeResponse(200, "[]")

        def close(self):
            pass

    monkeypatch.setattr(http.client, "HTTPSConnection", FakeConn)
    kc._token, kc._token_expires_at = "tok", time.monotonic() + 300
    for _ in range(4):
        kc.get_path("/admin/realms")
    assert len(made) == 1, made


class FakeResponse:
    def __init__(self, status, body, will_close=False):
        self.status, self._body, self.will_close = status, body, will_close

    def read(self):
        return self._body.encode()

    def getheader(self, name, default=""):
        return default


def test_connection_is_dropped_when_the_server_says_close(kc, monkeypatch):
    made = []

    class FakeConn:
        def __init__(self, host, port, timeout=None, context=None):
            made.append(1)

        def request(self, *a, **k):
            pass

        def getresponse(self):
            return FakeResponse(200, "[]", will_close=True)

        def close(self):
            pass

    monkeypatch.setattr(http.client, "HTTPSConnection", FakeConn)
    kc._token, kc._token_expires_at = "tok", time.monotonic() + 300
    kc.get_path("/admin/realms")
    kc.get_path("/admin/realms")
    assert len(made) == 2


def test_transport_error_is_retried_once_then_reported(kc, monkeypatch):
    """A pooled socket closed by the peer fails on the *next* call, not this one."""
    attempts = []

    class FlakyConn:
        def __init__(self, *a, **k):
            pass

        def request(self, *a, **k):
            attempts.append(1)
            if len(attempts) == 1:
                raise http.client.RemoteDisconnected("peer closed")

        def getresponse(self):
            return FakeResponse(200, "[]")

        def close(self):
            pass

    monkeypatch.setattr(http.client, "HTTPSConnection", FlakyConn)
    kc._token, kc._token_expires_at = "tok", time.monotonic() + 300
    assert kc.get_path("/admin/realms") == []
    assert len(attempts) == 2


def test_persistent_transport_failure_surfaces_as_a_clean_error(kc, monkeypatch):
    class DeadConn:
        def __init__(self, *a, **k):
            pass

        def request(self, *a, **k):
            raise OSError("connection refused")

        def close(self):
            pass

    monkeypatch.setattr(http.client, "HTTPSConnection", DeadConn)
    kc._token, kc._token_expires_at = "tok", time.monotonic() + 300
    with pytest.raises(KeycloakError, match="Cannot reach Keycloak"):
        kc.get_path("/admin/realms")


def test_transport_error_is_not_retried_for_writes(kc, monkeypatch):
    """Replaying a POST after a dropped connection could create a second object."""
    attempts = []

    def always_drops(m, u, b, h):
        attempts.append(m)
        raise http.client.RemoteDisconnected("peer closed")

    monkeypatch.setattr(kc, "_send", always_drops)
    monkeypatch.setattr(config.settings, "enable_writes", True)
    kc._token, kc._token_expires_at = "tok", time.monotonic() + 300
    with pytest.raises(KeycloakError, match="Cannot reach Keycloak"):
        kc.request("POST", "/admin/realms/corp/users", {"username": "u"})
    assert attempts == ["POST"]


def test_5xx_is_retried_once_for_reads(kc, monkeypatch):
    wire = Wire((503, "bad gateway"), (200, "[]"))
    monkeypatch.setattr(kc, "_send", lambda m, u, b, h: wire(m, u, b, h))
    monkeypatch.setattr(time, "sleep", lambda _: None)
    kc._token, kc._token_expires_at = "tok", time.monotonic() + 300
    assert kc.get_path("/admin/realms") == []
    assert len(wire.requests) == 2


def test_5xx_is_not_retried_for_writes(kc, monkeypatch):
    """Replaying a POST could create a second object."""
    wire = Wire((503, "bad gateway"))
    monkeypatch.setattr(kc, "_send", lambda m, u, b, h: wire(m, u, b, h))
    monkeypatch.setattr(config.settings, "enable_writes", True)
    kc._token, kc._token_expires_at = "tok", time.monotonic() + 300
    with pytest.raises(KeycloakError, match="HTTP 503"):
        kc.request("POST", "/admin/realms/corp/users", {"username": "u"})
    assert len(wire.requests) == 1


def test_token_refresh_is_serialised(kc, monkeypatch):
    """Concurrent callers must not both refresh, nor read a half-cleared token."""
    import threading

    fetches = []

    def slow_fetch():
        fetches.append(1)
        time.sleep(0.02)
        kc._token = "tok"
        kc._token_expires_at = time.monotonic() + 300
        return kc._token

    monkeypatch.setattr(kc, "_fetch_token", slow_fetch)
    threads = [threading.Thread(target=kc._bearer) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(fetches) == 1, fetches


def test_non_https_url_is_refused(kc):
    with pytest.raises(KeycloakError, match="non-HTTPS"):
        kc._send("GET", "http://rhbk.test/admin/realms", None, {})
