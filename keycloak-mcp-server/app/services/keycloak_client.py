"""Client for the Keycloak / RHBK Admin REST API.

Performs both reads (GET) and writes (POST/PUT/DELETE): `get`/`get_path` back
the read-only tools, and `request` backs the gated keycloak_write tools —
writes are refused unless MCP_ENABLE_WRITES is on (see `request()`), since
RHBK is normally owned by Terraform and a direct write can create drift.

ponytail: http.client + a cached token, no keycloak SDK dependency. The Admin
API is plain JSON over HTTP.

Three things here are performance-critical because every tool call goes through
them, and all three were measured before being changed (see LEDGER.md):

- the TLS context is built once, not rebuilt (and the CA bundle re-parsed) per
  request;
- connections are pooled per origin, so a call costs one round-trip instead of a
  fresh TCP+TLS handshake;
- token refresh is serialised, because the module-level client is shared by every
  concurrent request under streamable-http.
"""

from __future__ import annotations

import contextlib
import http.client
import json
import logging
import ssl
import threading
import time
import urllib.parse

from app import config

logger = logging.getLogger(__name__)

# Refresh this many seconds before the token actually expires.
_EXPIRY_SKEW = 30

# One bounded retry for transport failures and 5xx, on idempotent requests only.
_RETRY_STATUSES = frozenset({502, 503, 504})
_RETRY_BACKOFF_S = 0.25


class KeycloakError(RuntimeError):
    """Admin API call failed. Message is safe to surface to the caller.

    *code* lets a caller tell "retry this" from "never retry this" without
    parsing prose. *retryable* is derived, so the two can never disagree.
    """

    RETRYABLE = frozenset({"unavailable", "timeout"})

    def __init__(self, message: str, code: str = "error") -> None:
        super().__init__(message)
        self.code = code

    @property
    def retryable(self) -> bool:
        return self.code in self.RETRYABLE


class KeycloakClient:
    """Service-account (client_credentials) read-only Admin API client."""

    def __init__(self) -> None:
        self._token: str | None = None
        self._token_expires_at: float = 0.0
        # Guards token refresh and the pooled connection: this object is a
        # module-level singleton shared by every concurrent request.
        self._lock = threading.RLock()
        self._ssl_ctx: ssl.SSLContext | None = None
        self._ssl_key: tuple | None = None
        self._conn: http.client.HTTPSConnection | None = None
        self._conn_origin: str | None = None

    def _close_connection(self) -> None:
        if self._conn is not None:
            with contextlib.suppress(Exception):  # closing an already-dead socket
                self._conn.close()
        self._conn, self._conn_origin = None, None

    # --- config as properties so tests can patch config.settings ---
    @property
    def base_url(self) -> str:
        return config.settings.keycloak_url or ""

    @property
    def _ssl_context(self) -> ssl.SSLContext:
        """Build the TLS context once and reuse it.

        This used to be rebuilt per request, re-reading and re-parsing the CA
        bundle from disk every time. Keyed on the settings that define it so a
        test patching config.settings still gets a correct context.
        """
        s = config.settings
        key = (s.keycloak_verify_tls, s.keycloak_ca_bundle)
        with self._lock:
            if self._ssl_key != key:
                if s.keycloak_verify_tls:
                    ctx = ssl.create_default_context(cafile=s.keycloak_ca_bundle)
                else:
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                self._ssl_ctx, self._ssl_key = ctx, key
                self._close_connection()
            return self._ssl_ctx

    def _connection(self, origin: str) -> http.client.HTTPSConnection:
        """A pooled HTTPS connection for *origin* ("host:port")."""
        with self._lock:
            if self._conn is None or self._conn_origin != origin:
                self._close_connection()
                host, _, port = origin.partition(":")
                self._conn = http.client.HTTPSConnection(
                    host, int(port) if port else 443,
                    timeout=config.settings.keycloak_timeout,
                    context=self._ssl_context,
                )
                self._conn_origin = origin
            return self._conn

    def _send(self, method: str, url: str, body: bytes | None,
              headers: dict) -> tuple[int, str]:
        """One HTTP exchange on the pooled connection. No retry, no policy."""
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != "https":
            # http:// is rejected at config load; this catches a constructed URL.
            raise KeycloakError(f"Refusing a non-HTTPS request to {parts.scheme}://…",
                                code="config")
        origin = parts.netloc
        target = parts.path + (f"?{parts.query}" if parts.query else "")
        conn = self._connection(origin)
        with self._lock:
            conn.request(method, target, body=body, headers=headers)
            resp = conn.getresponse()
            payload = resp.read().decode("utf-8", errors="replace")
            status = resp.status
            # Honour the server's wish to close; the next call reconnects.
            if resp.will_close or resp.getheader("Connection", "").lower() == "close":
                self._close_connection()
        return status, payload

    def _open(self, method: str, url: str, body: bytes | None = None,
              headers: dict | None = None) -> tuple[int, str]:
        """Perform a request, retrying once on a dropped connection or 5xx.

        A pooled connection can be closed by the peer between calls, which
        surfaces as an exception on the *next* request rather than an error
        status — that retry is what makes pooling safe, not an optimisation.
        """
        headers = dict(headers or {})
        for attempt in (0, 1):
            try:
                status, payload = self._send(method, url, body, headers)
            except (http.client.HTTPException, OSError) as exc:
                self._close_connection()
                if attempt == 0 and method in ("GET", "HEAD"):
                    # Only idempotent methods are safe to blindly replay: a
                    # transport error gives no signal on whether the server
                    # already applied a POST/PUT/DELETE before the drop.
                    logger.debug("retrying after transport error: %s", exc)
                    continue
                raise KeycloakError(
                    f"Cannot reach Keycloak at {self.base_url}: {exc}",
                    code="unavailable") from exc
            if status in _RETRY_STATUSES and attempt == 0 and method in ("GET", "HEAD"):
                # A gateway in front of RHBK bouncing; retry the read once.
                self._close_connection()
                time.sleep(_RETRY_BACKOFF_S)
                continue
            return status, payload
        return status, payload

    def _fetch_token(self) -> str:
        s = config.settings
        if not (self.base_url and s.keycloak_client_id and s.keycloak_client_secret):
            raise KeycloakError(
                "Keycloak is not configured: set KEYCLOAK_URL, KEYCLOAK_CLIENT_ID and "
                "KEYCLOAK_CLIENT_SECRET.", code="config"
            )
        url = f"{self.base_url}/realms/{urllib.parse.quote(s.keycloak_realm)}/protocol/openid-connect/token"
        body = urllib.parse.urlencode({
            "grant_type": "client_credentials",
            "client_id": s.keycloak_client_id,
            "client_secret": s.keycloak_client_secret,
        }).encode()
        status, text = self._open(
            "POST", url, body,
            {"Content-Type": "application/x-www-form-urlencoded",
             "Content-Length": str(len(body))},
        )
        if status != 200:
            # Never echo the response body: a token endpoint error can contain
            # the submitted credential.
            raise KeycloakError(f"Token request failed with HTTP {status}",
                                code="unauthorized")
        data = json.loads(text)
        self._token = data["access_token"]
        self._token_expires_at = time.monotonic() + int(data.get("expires_in", 60)) - _EXPIRY_SKEW
        return self._token

    def _bearer(self) -> str:
        """Current token, refreshing once under the lock if it is stale.

        Without the lock, concurrent requests under streamable-http race: two
        refresh at once, or one reads self._token while another has nulled it
        on a 401/403 retry.
        """
        token = self._token
        if token and time.monotonic() < self._token_expires_at:
            return token
        with self._lock:
            # Another thread may have refreshed while we waited.
            if self._token and time.monotonic() < self._token_expires_at:
                return self._token
            return self._fetch_token()

    def request(self, method: str, path: str, body=None, params: dict | None = None):
        """Perform a write (POST/PUT/DELETE) against a server-absolute path.

        Defence in depth: this refuses outright unless writes are globally
        enabled, so a bug in a tool cannot mutate a server whose operator never
        turned writes on.
        """
        method = method.upper()
        if method == "GET":
            return self.get_path(path, params)
        if method not in {"POST", "PUT", "DELETE"}:
            raise KeycloakError(f"Unsupported method: {method}", code="invalid_params")
        if not config.settings.enable_writes:
            raise KeycloakError(
                "Direct Admin API writes are disabled (MCP_ENABLE_WRITES is off). "
                "Propose the change as a Terraform pull request instead.",
                code="writes_disabled"
            )

        url = f"{self.base_url}{path if path.startswith('/') else '/' + path}"
        if params:
            url += "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Authorization": f"Bearer {self._bearer()}"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        if data is not None:
            headers["Content-Length"] = str(len(data))
        status, text = self._open(method, url, data, headers)
        if status == 401:
            self._token = None
            headers["Authorization"] = f"Bearer {self._bearer()}"
            status, text = self._open(method, url, data, headers)
        if status == 403:
            # Keycloak creates a per-realm admin client when a realm is created,
            # so a token minted before that carries no roles for it. Refresh once
            # before believing the denial — "create realm then configure it" is
            # an ordinary sequence that would otherwise always fail.
            self._token = None
            headers["Authorization"] = f"Bearer {self._bearer()}"
            status, text = self._open(method, url, data, headers)
        if status == 403:
            raise KeycloakError(
                f"Forbidden: the service account lacks the manage role for {path}.",
                code="forbidden"
            )
        if status == 404:
            raise KeycloakError(f"Not found: {path}", code="not_found")
        if status == 409:
            raise KeycloakError(f"Conflict: {path} already exists or violates a constraint.",
                                code="conflict")
        if status >= 400:
            raise KeycloakError(f"Admin API {method} {path} failed with HTTP {status}: {text[:300]}",
                                code="unavailable" if status >= 500 else "error")
        # 201 Created returns the new resource id in the Location header; the
        # body is usually empty, so report the status the caller needs.
        if not text:
            return {"status": status}
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return text

    def get(self, path: str, params: dict | None = None):
        """GET a path below /admin/realms/.

        Args:
            path: e.g. "master/clients" — joined onto /admin/realms/.
            params: optional query string parameters.
        """
        return self.get_path(f"/admin/realms/{path.lstrip('/')}", params)

    def get_path(self, path: str, params: dict | None = None):
        """GET a server-absolute Admin API path, e.g. "/admin/realms/corp/clients"."""
        url = f"{self.base_url}{path if path.startswith('/') else '/' + path}"
        if params:
            url += "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
        status, text = self._open("GET", url, None,
                                  {"Authorization": f"Bearer {self._bearer()}"})
        if status == 401:
            # Token may have been revoked early; one forced refresh, then give up.
            self._token = None
            status, text = self._open("GET", url, None,
                                      {"Authorization": f"Bearer {self._bearer()}"})
        if status == 403:
            raise KeycloakError(
                f"Forbidden: the service account lacks the view role for {path}.",
                code="forbidden"
            )
        if status == 404:
            raise KeycloakError(f"Not found: {path}", code="not_found")
        if status == 501:
            # Keycloak answers 501 for endpoints whose feature is not enabled,
            # e.g. the *_management_permissions endpoints without
            # admin-fine-grained-authz.
            raise KeycloakError(
                f"Not implemented on this server: {path}. The required Keycloak "
                "feature is not enabled (e.g. admin-fine-grained-authz).",
                code="not_implemented"
            )
        if status >= 400:
            raise KeycloakError(f"Admin API GET {path} failed with HTTP {status}: {text[:300]}",
                                code="unavailable" if status >= 500 else "error")
        if not text:
            return None
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            # Not everything under /admin is JSON — localization texts come back
            # as plain text. Hand the caller the body rather than blowing up.
            return text


client = KeycloakClient()
