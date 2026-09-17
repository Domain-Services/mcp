"""Client for the EJBCA REST interface (`/ejbca/ejbca-rest-api`).

Why REST and not something else — see docs/COMPATIBILITY.md. Short version:
EJBCA **Community** has shipped a subset of the REST interface since 7.9.0.1
(the CA resource and the certificate resource, which is all a read-only server
needs); the SOAP/Web Service interface and the full Management REST API are
Enterprise. The CLI (`ejbca.sh`) exists in Community but requires shell access
to the application server, which is a heavier and less safe coupling than a
mutually-authenticated HTTPS call.

ponytail: http.client + a cached TLS context, no EJBCA SDK dependency — the
REST interface is plain JSON over mutually-authenticated HTTPS, and the
published SDKs are Java/Go. Structure (pooled connection, context cached on the
settings that define it, one bounded retry on idempotent calls) mirrors
`keycloak-mcp-server/app/services/keycloak_client.py`, which was measured.

EJBCA authenticates the TLS *client certificate*, so this client never sends a
credential in a header unless an OAuth token is explicitly configured, and it
never logs or returns either.
"""

from __future__ import annotations

import contextlib
import http.client
import json
import logging
import ssl
import threading
import urllib.parse

from app import config

logger = logging.getLogger(__name__)

# Bytes of an error body we are willing to quote back. EJBCA error bodies are
# short JSON; anything longer is a proxy's HTML page and unhelpful in context.
_ERROR_BODY_CHARS = 300


class EjbcaError(RuntimeError):
    """An EJBCA call failed. The message is safe to surface to the caller.

    `code` distinguishes the cases a caller must not confuse: an empty result
    is not a failure, and "you are not allowed" is not "it is not there".

        config        — this server is not configured to reach EJBCA
        unauthorized  — EJBCA did not accept the client identity (401)
        forbidden     — identity accepted, but it lacks the access rule (403)
        not_found     — the object does not exist (404)
        unsupported   — this EJBCA build does not implement the endpoint
                        (404 on a whole resource, 405, 501) — typically an
                        Enterprise-only or newer-version API
        invalid_params— EJBCA rejected the request as malformed (400/422)
        timeout       — no answer within EJBCA_TIMEOUT
        unavailable   — transport failure or 5xx
    """

    RETRYABLE = frozenset({"unavailable", "timeout"})

    def __init__(self, message: str, code: str = "error") -> None:
        super().__init__(message)
        self.code = code

    @property
    def retryable(self) -> bool:
        return self.code in self.RETRYABLE


class EjbcaClient:
    """Read-only REST client for one EJBCA instance."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._ssl_ctx: ssl.SSLContext | None = None
        self._ssl_key: tuple | None = None
        self._conn: http.client.HTTPSConnection | None = None
        self._conn_origin: str | None = None

    # --- config read as properties so tests can patch config.settings ---
    @property
    def base_url(self) -> str:
        s = config.settings
        return f"{s.ejbca_url}{s.rest_base_path}" if s.ejbca_url else ""

    def _close_connection(self) -> None:
        if self._conn is not None:
            with contextlib.suppress(Exception):   # closing an already-dead socket
                self._conn.close()
        self._conn, self._conn_origin = None, None

    @property
    def _ssl_context(self) -> ssl.SSLContext:
        """Build the TLS context once and reuse it.

        Keyed on the settings that define it, so a test patching
        config.settings still gets a correct context, and so the client
        certificate and CA bundle are not re-read from disk per request.
        """
        s = config.settings
        key = (s.verify_tls, s.ca_bundle, s.client_cert, s.client_key,
               bool(s.client_key_password))
        with self._lock:
            if self._ssl_key != key:
                ctx = ssl.create_default_context(cafile=s.ca_bundle)
                if not s.verify_tls:
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                if s.client_cert:
                    try:
                        ctx.load_cert_chain(s.client_cert, s.client_key,
                                            s.client_key_password)
                    except (OSError, ssl.SSLError) as exc:
                        # Never echo the exception's argument list: for an
                        # encrypted key ssl puts the passphrase-prompt state in
                        # it. Type and file name are enough to act on.
                        raise EjbcaError(
                            f"Cannot load the client certificate from {s.client_cert}: "
                            f"{type(exc).__name__}. Check the PEM files and "
                            "EJBCA_CLIENT_KEY_PASSWORD.", code="config") from None
                self._ssl_ctx, self._ssl_key = ctx, key
                self._close_connection()
            return self._ssl_ctx

    def _connection(self, origin: str) -> http.client.HTTPSConnection:
        with self._lock:
            if self._conn is None or self._conn_origin != origin:
                self._close_connection()
                host, _, port = origin.partition(":")
                self._conn = http.client.HTTPSConnection(
                    host, int(port) if port else 443,
                    timeout=config.settings.timeout,
                    context=self._ssl_context,
                )
                self._conn_origin = origin
            return self._conn

    def _send(self, method: str, url: str, body: bytes | None,
              headers: dict) -> tuple[int, str]:
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != "https":
            raise EjbcaError(f"Refusing a non-HTTPS request to {parts.scheme}://…",
                             code="config")
        target = parts.path + (f"?{parts.query}" if parts.query else "")
        conn = self._connection(parts.netloc)
        with self._lock:
            conn.request(method, target, body=body, headers=headers)
            resp = conn.getresponse()
            payload = resp.read().decode("utf-8", errors="replace")
            status = resp.status
            if resp.will_close or resp.getheader("Connection", "").lower() == "close":
                self._close_connection()
        return status, payload

    def _open(self, method: str, url: str, body: bytes | None,
              headers: dict) -> tuple[int, str]:
        """One request, retried once on a dropped pooled connection.

        A pooled connection can be closed by the peer between calls, surfacing
        on the *next* request as an exception rather than a status. That retry
        is what makes pooling safe, not an optimisation. Every call this server
        makes is a read, so replaying is always safe.
        """
        for attempt in (0, 1):
            try:
                return self._send(method, url, body, headers)
            except TimeoutError as exc:
                self._close_connection()
                raise EjbcaError(
                    f"EJBCA did not respond within {config.settings.timeout}s. The "
                    "query may be too broad for the certificate database; narrow it "
                    "or raise EJBCA_TIMEOUT.", code="timeout") from exc
            except ssl.SSLError as exc:
                self._close_connection()
                raise EjbcaError(
                    f"TLS handshake with EJBCA failed: {exc.reason or type(exc).__name__}. "
                    "Check EJBCA_CA_BUNDLE and that the client certificate is trusted by "
                    "the server.", code="config") from None
            except (http.client.HTTPException, OSError) as exc:
                self._close_connection()
                if attempt == 0:
                    logger.debug("retrying after transport error: %s", exc)
                    continue
                raise EjbcaError(f"Cannot reach EJBCA at {config.settings.ejbca_url}: {exc}",
                                 code="unavailable") from exc
        raise AssertionError("unreachable")     # pragma: no cover

    def _raise_for_status(self, status: int, text: str, path: str):
        if status == 401:
            raise EjbcaError(
                f"EJBCA rejected the client identity for {path} (401). The client "
                "certificate is not a known administrator, or the OAuth token is "
                "invalid/expired.", code="unauthorized")
        if status == 403:
            raise EjbcaError(
                f"Forbidden: the configured administrator lacks the access rule for {path} "
                "(403). Read tools need /ca_functionality/view_certificate and view access "
                "to the CA in question.", code="forbidden")
        if status == 404:
            # EJBCA answers 404 both for "this object does not exist" and for
            # "this deployment does not have this API". Path depth is the only
            # signal available: a bare resource root that 404s is not deployed.
            raise EjbcaError(f"Not found: {path}", code="not_found")
        if status in (405, 501):
            raise EjbcaError(
                f"This EJBCA build does not implement {path} (HTTP {status}). It is most "
                "likely an EJBCA Enterprise or newer-version endpoint.", code="unsupported")
        if status in (400, 422):
            raise EjbcaError(f"EJBCA rejected the request to {path} as invalid: "
                             f"{text[:_ERROR_BODY_CHARS]}", code="invalid_params")
        if status >= 400:
            raise EjbcaError(
                f"EJBCA request to {path} failed with HTTP {status}: "
                f"{text[:_ERROR_BODY_CHARS]}",
                code="unavailable" if status >= 500 else "error")

    def request(self, method: str, path: str, body=None, params: dict | None = None):
        """Call a REST path relative to the REST base, e.g. "/v1/ca".

        Only GET and POST are ever issued: POST because EJBCA's certificate
        *search* is a POST with a criteria body. Nothing here mutates, and the
        method is not caller-controlled — each tool passes a literal.
        """
        method = method.upper()
        if method not in {"GET", "POST"}:
            raise EjbcaError(f"Unsupported method: {method}", code="invalid_params")
        if not config.settings.ejbca_url:
            raise EjbcaError(
                "EJBCA is not configured: set EJBCA_URL (and EJBCA_CLIENT_CERT / "
                "EJBCA_CLIENT_KEY for administrator authentication).", code="config")

        url = self.base_url + (path if path.startswith("/") else "/" + path)
        if params:
            url += "?" + urllib.parse.urlencode(
                {k: v for k, v in params.items() if v is not None})
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Accept": "application/json"}
        if config.settings.oauth_token:
            headers["Authorization"] = f"Bearer {config.settings.oauth_token}"
        if data is not None:
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(data))

        status, text = self._open(method, url, data, headers)
        self._raise_for_status(status, text, path)
        if not text:
            return None
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            # /v1/ca/{dn}/certificate/download returns PEM, not JSON.
            return text

    def get(self, path: str, params: dict | None = None):
        return self.request("GET", path, params=params)

    # ------------------------------------------------------------ capabilities
    def resource_status(self, resource: str) -> dict:
        """`GET /v{n}/{resource}/status` — EJBCA's own version/liveness probe.

        Returns {"available": bool, ...}. Never raises: capability detection
        that fails the whole call the moment one resource is missing would
        defeat its own purpose.
        """
        path = f"/{resource}/status"
        try:
            payload = self.get(path)
        except EjbcaError as exc:
            return {"available": False, "reason": exc.code, "detail": str(exc)}
        if not isinstance(payload, dict):
            return {"available": False, "reason": "unsupported",
                    "detail": f"{path} did not return a JSON object."}
        return {"available": True, "status": payload.get("status"),
                "api_version": payload.get("version"), "revision": payload.get("revision")}


client = EjbcaClient()
