"""Configuration and environment settings for the Keycloak (RHBK) MCP server."""

import logging
import os
from dataclasses import dataclass, field
from pathlib import Path

logger = logging.getLogger(__name__)


# Write namespaces. Defined here rather than in write_gate because config is
# imported by everything: config -> write_gate -> audit -> config was a cycle
# that only surfaced when write_gate happened to be imported first.
WRITE_NAMESPACES = ("realm", "user", "group", "client", "role", "idp", "auth",
                    "session", "authz")


def _env_flag(name: str, default: str = "false") -> bool:
    return os.environ.get(name, default).lower() in {"1", "true", "yes", "on"}


@dataclass
class Settings:
    """Settings loaded from environment variables.

    Two halves: a read-only connection to the live RHBK Admin API, and the
    Terraform repo that is the only supported way to change it.
    """

    # --- Keycloak / RHBK (read-only Admin API) ---
    keycloak_url: str | None
    keycloak_realm: str  # realm holding the service-account client
    keycloak_client_id: str | None
    keycloak_client_secret: str | None = field(repr=False)
    keycloak_verify_tls: bool = True
    keycloak_ca_bundle: str | None = None
    keycloak_timeout: int = 30
    # Off by default: these endpoints return live secrets into an LLM context.
    allow_secret_reads: bool = False

    # --- Direct Admin API write gates (all default off) ---
    # RHBK is owned by Terraform, so the supported way to change it is a pull
    # request. These gates exist for the operations Terraform cannot express
    # (session revocation, credential reset) and for environments that are not
    # under GitOps. A namespace's write tools are not registered with the MCP
    # server at all unless the global flag AND its own flag are on.
    enable_writes: bool = False
    enable_writes_realm: bool = False
    enable_writes_user: bool = False
    enable_writes_group: bool = False
    enable_writes_client: bool = False
    enable_writes_role: bool = False
    enable_writes_idp: bool = False
    enable_writes_auth: bool = False
    enable_writes_session: bool = False
    enable_writes_authz: bool = False

    # --- Terraform repo (the write path) ---
    repo_path: Path = Path("/data/keycloak-tf")
    repo_url: str | None = None
    git_token: str | None = field(default=None, repr=False)
    # Both are repo-relative; templates are read from the repo so they stay
    # versioned with the Terraform that consumes them.
    # Templates live here, one <resource_type>.tf.tmpl per proposable resource.
    tf_templates_dir: str = "templates"
    # Rendered files land here. "{resource_type}s" -> clients/, client_scopes/,
    # identity_providers/ ... matching the usual repo layout.
    tf_dir_pattern: str = "{resource_type}s"

    # --- Git workflow guardrails (same vocabulary as winfra-mcp-server) ---
    protected_branches: tuple[str, ...] = ("main", "master", "production", "prod")
    default_target_branch: str = "main"
    allowed_pr_target_branches: tuple[str, ...] = ("main",)
    branch_prefix: str = "keycloak"

    # --- Bitbucket Server / DC ---
    bitbucket_base_url: str | None = None
    bitbucket_project_key: str | None = None
    bitbucket_repo_slug: str | None = None
    bitbucket_token: str | None = field(default=None, repr=False)

    # --- Limits / audit ---
    max_results: int = 500
    # Bytes of serialised JSON a single response may occupy. 60 kB is roughly
    # 15k tokens, comfortably under the ~25k-token cap agent harnesses apply.
    # 56 of 75 list operations have no paging, so this is their only bound.
    max_response_bytes: int = 60_000
    audit_log_path: Path | None = None
    environment: str = "production"
    server_name: str = "keycloak-management-server"

    _warnings: list[str] = field(default_factory=list, repr=False)

    def validate(self) -> list[str]:
        warnings: list[str] = []

        if not self.keycloak_url:
            warnings.append("KEYCLOAK_URL is not set. All read tools will fail.")
        elif self.keycloak_url.startswith("http://"):
            # Client-credentials secret over cleartext. Fail closed.
            raise ValueError(
                "KEYCLOAK_URL uses http://; the client secret would cross the wire in "
                "cleartext. Use https://."
            )

        if self.keycloak_url and not (self.keycloak_client_id and self.keycloak_client_secret):
            warnings.append(
                "KEYCLOAK_CLIENT_ID/KEYCLOAK_CLIENT_SECRET are not both set. "
                "The Admin API read tools cannot authenticate."
            )

        if self.allow_secret_reads:
            warnings.append(
                "KEYCLOAK_ALLOW_SECRET_READS is enabled: client secrets and user "
                "credentials can be read into the model's context and transcripts."
            )

        if self.enable_writes:
            enabled = [ns for ns in WRITE_NAMESPACES
                       if getattr(self, f"enable_writes_{ns}")]
            warnings.append(
                f"MCP_ENABLE_WRITES is enabled (namespaces: {','.join(enabled) or 'none'}). "
                "Direct Admin API writes bypass the Terraform/GitOps boundary and will be "
                "reverted by the next apply for resources Terraform owns."
            )

        if not self.keycloak_verify_tls:
            warnings.append(
                "KEYCLOAK_VERIFY_TLS is disabled: the RHBK server's identity is not verified. "
                "Set KEYCLOAK_CA_BUNDLE to your internal CA instead."
            )

        if not self.repo_url:
            warnings.append(
                "KEYCLOAK_TF_REPO_URL is not set. The Terraform PR (write) tools will fail."
            )

        bb = [self.bitbucket_base_url, self.bitbucket_project_key,
              self.bitbucket_repo_slug, self.bitbucket_token]
        if 0 < sum(1 for f in bb if f) < len(bb):
            warnings.append(
                "Bitbucket integration is partially configured. All of BITBUCKET_BASE_URL, "
                "BITBUCKET_PROJECT_KEY, BITBUCKET_REPO_SLUG and BITBUCKET_TOKEN must be set."
            )

        if self.audit_log_path:
            try:
                self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
                if not os.access(self.audit_log_path.parent, os.W_OK):
                    warnings.append(f"Audit log directory is not writable: {self.audit_log_path.parent}")
            except OSError as exc:
                warnings.append(f"Cannot prepare audit log directory: {exc}")

        self._warnings = warnings
        return warnings

    def log_summary(self) -> None:
        logger.info(
            "Config summary: environment=%s keycloak_url=%s repo=%s templates=%s dirs=%s",
            self.environment, self.keycloak_url, self.repo_url,
            self.tf_templates_dir, self.tf_dir_pattern,
        )
        for warning in self._warnings:
            logger.warning("Config warning: %s", warning)

    @classmethod
    def from_env(cls) -> "Settings":
        def csv(name: str, default: str) -> tuple[str, ...]:
            return tuple(p.strip() for p in os.environ.get(name, default).split(",") if p.strip())

        audit_raw = os.environ.get("KEYCLOAK_AUDIT_LOG_PATH", "")

        instance = cls(
            keycloak_url=(os.environ.get("KEYCLOAK_URL") or "").rstrip("/") or None,
            keycloak_realm=os.environ.get("KEYCLOAK_REALM", "master"),
            keycloak_client_id=os.environ.get("KEYCLOAK_CLIENT_ID"),
            keycloak_client_secret=os.environ.get("KEYCLOAK_CLIENT_SECRET"),
            keycloak_verify_tls=_env_flag("KEYCLOAK_VERIFY_TLS", "true"),
            keycloak_ca_bundle=os.environ.get("KEYCLOAK_CA_BUNDLE") or None,
            keycloak_timeout=int(os.environ.get("KEYCLOAK_TIMEOUT", "30")),
            allow_secret_reads=_env_flag("KEYCLOAK_ALLOW_SECRET_READS"),
            enable_writes=_env_flag("MCP_ENABLE_WRITES"),
            enable_writes_realm=_env_flag("MCP_ENABLE_WRITES_REALM"),
            enable_writes_user=_env_flag("MCP_ENABLE_WRITES_USER"),
            enable_writes_group=_env_flag("MCP_ENABLE_WRITES_GROUP"),
            enable_writes_client=_env_flag("MCP_ENABLE_WRITES_CLIENT"),
            enable_writes_role=_env_flag("MCP_ENABLE_WRITES_ROLE"),
            enable_writes_idp=_env_flag("MCP_ENABLE_WRITES_IDP"),
            enable_writes_auth=_env_flag("MCP_ENABLE_WRITES_AUTH"),
            enable_writes_session=_env_flag("MCP_ENABLE_WRITES_SESSION"),
            enable_writes_authz=_env_flag("MCP_ENABLE_WRITES_AUTHZ"),
            repo_path=Path(os.environ.get("KEYCLOAK_TF_REPO_PATH", "/data/keycloak-tf")),
            repo_url=os.environ.get("KEYCLOAK_TF_REPO_URL"),
            git_token=os.environ.get("GIT_TOKEN"),
            tf_templates_dir=os.environ.get("KEYCLOAK_TF_TEMPLATES_DIR", "templates").strip("/"),
            tf_dir_pattern=os.environ.get("KEYCLOAK_TF_DIR_PATTERN", "{resource_type}s").strip("/"),
            protected_branches=csv("KEYCLOAK_PROTECTED_BRANCHES", "main,master,production,prod"),
            default_target_branch=os.environ.get("KEYCLOAK_DEFAULT_TARGET_BRANCH", "main"),
            allowed_pr_target_branches=csv("KEYCLOAK_ALLOWED_PR_TARGET_BRANCHES", "main"),
            branch_prefix=os.environ.get("KEYCLOAK_BRANCH_PREFIX", "keycloak"),
            bitbucket_base_url=os.environ.get("BITBUCKET_BASE_URL"),
            bitbucket_project_key=os.environ.get("BITBUCKET_PROJECT_KEY"),
            bitbucket_repo_slug=os.environ.get("BITBUCKET_REPO_SLUG"),
            bitbucket_token=os.environ.get("BITBUCKET_TOKEN"),
            max_results=int(os.environ.get("MCP_MAX_RESULTS", "500")),
            max_response_bytes=int(os.environ.get("MCP_MAX_RESPONSE_BYTES", "60000")),
            audit_log_path=Path(audit_raw) if audit_raw else None,
            environment=os.environ.get("KEYCLOAK_ENVIRONMENT", "production").strip().lower(),
        )
        instance.validate()
        return instance


settings = Settings.from_env()
