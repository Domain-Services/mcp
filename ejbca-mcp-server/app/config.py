"""Configuration and environment settings for the EJBCA MCP server.

Read-only by design: there is no write gate here because no write tool exists.
Everything below describes how to *reach* an EJBCA Community instance and how
much of it a single response may return.
"""

import logging
import os
from dataclasses import dataclass, field
from pathlib import Path

logger = logging.getLogger(__name__)


def _env_flag(name: str, default: str = "false") -> bool:
    return os.environ.get(name, default).lower() in {"1", "true", "yes", "on"}


@dataclass
class Settings:
    """Settings loaded from environment variables.

    EJBCA's REST interface authenticates the *client certificate* presented
    during the TLS handshake (the administrator identity), and — from EJBCA 8 —
    optionally an OAuth bearer token. Both are supported; the client
    certificate is the one Community deployments normally use.
    """

    # --- EJBCA connection ---
    ejbca_url: str | None
    # The REST context root. Configurable because a reverse proxy in front of
    # EJBCA may re-root it; the default is what the WildFly deployment serves.
    rest_base_path: str = "/ejbca/ejbca-rest-api"
    client_cert: str | None = None        # PEM, may also contain the key
    client_key: str | None = None         # PEM private key (if separate)
    client_key_password: str | None = field(default=None, repr=False)
    oauth_token: str | None = field(default=None, repr=False)
    verify_tls: bool = True
    ca_bundle: str | None = None
    timeout: int = 30

    # --- Limits ---
    # EJBCA databases hold millions of certificates; every list tool is bounded
    # by both of these and says so in the response when a bound bit.
    max_results: int = 200
    # Bytes of serialised JSON a single response may occupy. A single PEM
    # certificate is ~2 kB, so 60 kB is roughly 25 full certificates.
    max_response_bytes: int = 60_000

    environment: str = "production"
    server_name: str = "ejbca-mcp-server"

    _warnings: list[str] = field(default_factory=list, repr=False)

    def validate(self) -> list[str]:
        warnings: list[str] = []

        if not self.ejbca_url:
            warnings.append("EJBCA_URL is not set. All tools will fail with a config error.")
        elif self.ejbca_url.startswith("http://"):
            # EJBCA authenticates by client certificate during the TLS
            # handshake; over cleartext there is no handshake to authenticate
            # in. Fail closed rather than silently degrading to anonymous.
            raise ValueError(
                "EJBCA_URL uses http://; the REST interface authenticates the TLS client "
                "certificate, which cleartext cannot carry. Use https:// (port 8443)."
            )

        if not (self.client_cert or self.oauth_token):
            warnings.append(
                "Neither EJBCA_CLIENT_CERT nor EJBCA_OAUTH_TOKEN is set. EJBCA will treat "
                "the connection as unauthenticated and most endpoints will return 403."
            )

        for label, value in (("EJBCA_CLIENT_CERT", self.client_cert),
                             ("EJBCA_CLIENT_KEY", self.client_key),
                             ("EJBCA_CA_BUNDLE", self.ca_bundle)):
            if value and not Path(value).is_file():
                warnings.append(f"{label} points at {value}, which is not a readable file.")

        if not self.verify_tls:
            warnings.append(
                "EJBCA_VERIFY_TLS is disabled: the CA server's identity is not verified, so "
                "this connection is trivially interceptable. Set EJBCA_CA_BUNDLE to the CA "
                "that signed EJBCA's TLS certificate instead."
            )

        self._warnings = warnings
        return warnings

    def log_summary(self) -> None:
        logger.info(
            "Config summary: environment=%s url=%s rest_base=%s auth=%s verify_tls=%s "
            "max_results=%s",
            self.environment, self.ejbca_url, self.rest_base_path,
            self.auth_mode, self.verify_tls, self.max_results,
        )
        for warning in self._warnings:
            logger.warning("Config warning: %s", warning)

    @property
    def auth_mode(self) -> str:
        """How this process authenticates. Never reports the material itself."""
        modes = []
        if self.client_cert:
            modes.append("client_certificate")
        if self.oauth_token:
            modes.append("oauth_bearer")
        return "+".join(modes) or "none"

    @classmethod
    def from_env(cls) -> "Settings":
        instance = cls(
            ejbca_url=(os.environ.get("EJBCA_URL") or "").rstrip("/") or None,
            rest_base_path="/" + os.environ.get(
                "EJBCA_REST_BASE_PATH", "/ejbca/ejbca-rest-api").strip("/"),
            client_cert=os.environ.get("EJBCA_CLIENT_CERT") or None,
            client_key=os.environ.get("EJBCA_CLIENT_KEY") or None,
            client_key_password=os.environ.get("EJBCA_CLIENT_KEY_PASSWORD") or None,
            oauth_token=os.environ.get("EJBCA_OAUTH_TOKEN") or None,
            verify_tls=_env_flag("EJBCA_VERIFY_TLS", "true"),
            ca_bundle=os.environ.get("EJBCA_CA_BUNDLE") or None,
            timeout=int(os.environ.get("EJBCA_TIMEOUT", "30")),
            max_results=int(os.environ.get("MCP_MAX_RESULTS", "200")),
            max_response_bytes=int(os.environ.get("MCP_MAX_RESPONSE_BYTES", "60000")),
            environment=os.environ.get("EJBCA_ENVIRONMENT", "production").strip().lower(),
        )
        instance.validate()
        return instance


settings = Settings.from_env()
