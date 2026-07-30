"""Configuration and environment settings."""

import logging
import os
from dataclasses import dataclass, field
from pathlib import Path

logger = logging.getLogger(__name__)


@dataclass
class Settings:
    """Application settings loaded from environment variables."""

    # GPO Repository settings
    repo_path: Path
    repo_url: str | None
    git_token: str | None = field(repr=False)

    # Git workflow guardrails
    protected_branches: tuple[str, ...]
    default_target_branch: str
    allowed_pr_target_branches: tuple[str, ...]

    # Internal backend API (privileged execution boundary)
    backend_api_url: str | None
    backend_api_token: str | None = field(repr=False)
    backend_api_host: str
    backend_api_port: int

    # Bitbucket Server / Data Center (on-prem) PR integration
    bitbucket_base_url: str | None
    bitbucket_project_key: str | None
    bitbucket_repo_slug: str | None
    bitbucket_token: str | None = field(repr=False)

    # HTTP request limits
    max_bytes_per_req: int

    # Security / audit settings
    allow_direct_git_writes: bool
    enforce_backend_boundary: bool
    audit_log_path: Path | None

    # Runtime mode
    environment: str

    # Live-domain remoting (PSRP)
    psrp_user: str | None = None
    psrp_password: str | None = field(default=None, repr=False)
    psrp_ssl: bool = False
    psrp_auth: str = "kerberos"
    psrp_allow_ntlm: bool = False
    psrp_timeout: int = 60
    default_server: str | None = None
    # Host to run DFS cmdlets on. The DFS management module (RSAT-DFS-Mgmt-Con)
    # frequently lives on a file server rather than a DC, and every dfs tool used
    # to fall back to default_server — so on a DC without the module all 12 failed
    # with "not recognized as the name of a cmdlet" and there was no way to
    # redirect them short of passing server= on every single call.
    dfs_server: str | None = None
    dc_list: tuple[str, ...] = ()
    fanout_workers: int = 8
    max_results: int = 500
    # Hard ceiling on a single tool response. Anthropic's guidance puts a
    # ~25k-token budget on one result; 400 KB of JSON is comfortably past it.
    max_response_bytes: int = 400_000
    # DC-list cache. The set of DCs changes on promotion/demotion — rare —
    # while every fan-out tool pays a round trip to enumerate it. 0 disables.
    dc_list_cache_ttl: int = 300

    # Write gates (all default off; namespace flags AND with the global flag)
    enable_writes: bool = False
    enable_writes_gpo: bool = False
    enable_writes_dhcp: bool = False
    enable_writes_dns: bool = False
    enable_writes_dfs: bool = False
    enable_writes_ad: bool = False
    enable_writes_endpoint: bool = False

    # Server settings
    server_name: str = "winfra-management-server"

    # Collected validation warnings (populated by validate())
    _warnings: list[str] = field(default_factory=list, repr=False)

    def validate(self) -> list[str]:
        """Check cross-field consistency and return list of warnings.

        Warnings are also stored on self._warnings for later inspection.
        """
        warnings: list[str] = []

        # --- Backend boundary ---
        if self.enforce_backend_boundary and not self.backend_api_url:
            warnings.append(
                "GPO_ENFORCE_BACKEND_BOUNDARY is true but GPO_BACKEND_API_URL is not set. "
                "All write operations will be blocked."
            )

        if self.backend_api_url and not self.backend_api_token:
            warnings.append(
                "GPO_BACKEND_API_URL is set but GPO_BACKEND_API_TOKEN is empty. "
                "The backend API will reject all requests (fail-closed)."
            )

        # --- Permissive mode warnings ---
        if self.allow_direct_git_writes:
            warnings.append(
                "GPO_ALLOW_DIRECT_GIT_WRITES is enabled. "
                "The MCP/LLM layer can push directly to Git."
            )

        if not self.enforce_backend_boundary:
            warnings.append(
                "GPO_ENFORCE_BACKEND_BOUNDARY is disabled. "
                "Privileged execution boundary is not enforced."
            )

        # --- Bitbucket partial configuration ---
        bb_fields = [
            self.bitbucket_base_url,
            self.bitbucket_project_key,
            self.bitbucket_repo_slug,
            self.bitbucket_token,
        ]
        bb_set = sum(1 for f in bb_fields if f)
        if 0 < bb_set < len(bb_fields):
            warnings.append(
                "Bitbucket integration is partially configured. All of BITBUCKET_BASE_URL, "
                "BITBUCKET_PROJECT_KEY, BITBUCKET_REPO_SLUG, and BITBUCKET_TOKEN must be set."
            )

        # --- Live-domain remoting / write gates ---
        if self.enable_writes:
            enabled_ns = [
                ns for ns in ("gpo", "dhcp", "dns", "dfs", "ad", "endpoint")
                if getattr(self, f"enable_writes_{ns}")
            ]
            warnings.append(
                f"MCP_ENABLE_WRITES is enabled (namespaces: {','.join(enabled_ns) or 'none'}). "
                "Write tools will be registered with the MCP server."
            )
        if (self.default_server or self.dc_list) and not (self.psrp_user and self.psrp_password):
            warnings.append(
                "PSRP target servers are configured but AD_PSRP_USER/AD_PSRP_PASSWORD are not set. "
                "Live-domain tools will fail to authenticate."
            )
        if self.psrp_auth == "basic" and not self.psrp_ssl:
            # Fail closed: Basic puts the domain password on the wire in the clear
            # and cannot verify the server. A warning nobody reads is not a control.
            raise ValueError(
                "AD_PSRP_AUTH=basic without AD_PSRP_SSL sends credentials in cleartext to an "
                "unverified server. Enable HTTPS (AD_PSRP_SSL=true) or use Kerberos."
            )
        if self.psrp_auth == "ntlm" and not self.psrp_ssl:
            warnings.append(
                "AD_PSRP_AUTH=ntlm without AD_PSRP_SSL cannot verify server identity "
                "(NTLM has no server auth). Prefer Kerberos, or enable HTTPS (AD_PSRP_SSL=true)."
            )
        if self.psrp_allow_ntlm:
            warnings.append(
                "AD_PSRP_ALLOW_NTLM is enabled: targeting DCs by IP / NTLM fallback is permitted, "
                "which cannot cryptographically verify the server. Target DCs by FQDN over Kerberos."
            )

        # --- Audit path validation ---
        if self.audit_log_path:
            try:
                self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
                if self.audit_log_path.parent.exists() and not os.access(
                    self.audit_log_path.parent, os.W_OK
                ):
                    warnings.append(
                        f"Audit log directory is not writable: {self.audit_log_path.parent}"
                    )
            except OSError as exc:
                warnings.append(f"Cannot prepare audit log directory: {exc}")

        self._warnings = warnings
        return warnings

    def log_summary(self) -> None:
        """Log a startup configuration summary and any validation warnings."""
        logger.info(
            "Config summary: environment=%s enforce_backend_boundary=%s "
            "allow_direct_git_writes=%s protected_branches=%s",
            self.environment,
            self.enforce_backend_boundary,
            self.allow_direct_git_writes,
            ",".join(self.protected_branches),
        )
        for warning in self._warnings:
            logger.warning("Config warning: %s", warning)

    @classmethod
    def from_env(cls) -> "Settings":
        """Load settings from environment variables."""
        repo_path_str = os.environ.get("GPO_REPO_PATH", "/data/gpo-repo")
        protected_branches_raw = os.environ.get("GPO_PROTECTED_BRANCHES", "main,master,production,prod")
        protected_branches = tuple(
            b.strip() for b in protected_branches_raw.split(",") if b.strip()
        )

        allowed_targets_raw = os.environ.get("GPO_ALLOWED_PR_TARGET_BRANCHES", "main")
        allowed_pr_target_branches = tuple(
            b.strip() for b in allowed_targets_raw.split(",") if b.strip()
        )

        allow_direct_git_writes = os.environ.get("GPO_ALLOW_DIRECT_GIT_WRITES", "false").lower() in {
            "1", "true", "yes", "on"
        }

        enforce_backend_boundary = os.environ.get("GPO_ENFORCE_BACKEND_BOUNDARY", "true").lower() in {
            "1", "true", "yes", "on"
        }

        audit_log_path_raw = os.environ.get("GPO_AUDIT_LOG_PATH", "")
        audit_log_path = Path(audit_log_path_raw) if audit_log_path_raw else None

        def env_flag(name: str, default: str = "false") -> bool:
            return os.environ.get(name, default).lower() in {"1", "true", "yes", "on"}

        dc_list = tuple(
            h.strip() for h in os.environ.get("AD_DC_LIST", "").split(",") if h.strip()
        )

        instance = cls(
            repo_path=Path(repo_path_str),
            repo_url=os.environ.get("GPO_REPO_URL"),
            git_token=os.environ.get("GIT_TOKEN") or os.environ.get("GITHUB_TOKEN"),
            protected_branches=protected_branches,
            default_target_branch=os.environ.get("GPO_DEFAULT_TARGET_BRANCH", "main"),
            allowed_pr_target_branches=allowed_pr_target_branches,
            backend_api_url=os.environ.get("GPO_BACKEND_API_URL"),
            backend_api_token=os.environ.get("GPO_BACKEND_API_TOKEN"),
            backend_api_host=os.environ.get("GPO_BACKEND_API_HOST", "127.0.0.1"),
            backend_api_port=int(os.environ.get("GPO_BACKEND_API_PORT", "8088")),
            bitbucket_base_url=os.environ.get("BITBUCKET_BASE_URL"),
            bitbucket_project_key=os.environ.get("BITBUCKET_PROJECT_KEY"),
            bitbucket_repo_slug=os.environ.get("BITBUCKET_REPO_SLUG"),
            bitbucket_token=os.environ.get("BITBUCKET_TOKEN"),
            max_bytes_per_req=int(os.environ.get("MAX_BODY_BYTES", "50_000_000")),
            allow_direct_git_writes=allow_direct_git_writes,
            enforce_backend_boundary=enforce_backend_boundary,
            audit_log_path=audit_log_path,
            psrp_user=os.environ.get("AD_PSRP_USER"),
            psrp_password=os.environ.get("AD_PSRP_PASSWORD"),
            psrp_ssl=env_flag("AD_PSRP_SSL"),
            psrp_auth=os.environ.get("AD_PSRP_AUTH", "kerberos").strip().lower() or "kerberos",
            psrp_allow_ntlm=env_flag("AD_PSRP_ALLOW_NTLM"),
            psrp_timeout=int(os.environ.get("AD_PSRP_TIMEOUT", "60")),
            default_server=os.environ.get("AD_DEFAULT_SERVER"),
            dfs_server=os.environ.get("DFS_DEFAULT_SERVER"),
            dc_list=dc_list,
            fanout_workers=int(os.environ.get("AD_FANOUT_WORKERS", "8")),
            max_results=int(os.environ.get("MCP_MAX_RESULTS", "500")),
            max_response_bytes=int(os.environ.get("MCP_MAX_RESPONSE_BYTES", "400000")),
            dc_list_cache_ttl=int(os.environ.get("AD_DC_LIST_CACHE_TTL", "300")),
            enable_writes=env_flag("MCP_ENABLE_WRITES"),
            enable_writes_gpo=env_flag("MCP_ENABLE_WRITES_GPO"),
            enable_writes_dhcp=env_flag("MCP_ENABLE_WRITES_DHCP"),
            enable_writes_dns=env_flag("MCP_ENABLE_WRITES_DNS"),
            enable_writes_dfs=env_flag("MCP_ENABLE_WRITES_DFS"),
            enable_writes_ad=env_flag("MCP_ENABLE_WRITES_AD"),
            enable_writes_endpoint=env_flag("MCP_ENABLE_WRITES_ENDPOINT"),
            environment=os.environ.get("GPO_ENVIRONMENT", "production").strip().lower() or "production",

        )

        instance.validate()
        return instance


# Global settings instance
settings = Settings.from_env()
