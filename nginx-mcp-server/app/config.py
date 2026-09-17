"""Runtime configuration — environment variables only.

Everything that identifies a *target* lives in the inventory file
(``app/inventory.py``), not here. This module only carries process-level
settings: where the inventory is, where audit lines go, and the global
resource ceilings that bound every tool.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from pathlib import Path

logger = logging.getLogger(__name__)


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw)
    except ValueError:
        logger.warning("Ignoring non-integer %s=%r, using %d", name, raw, default)
        return default


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_path(name: str, default: str | None) -> Path | None:
    raw = os.environ.get(name, default)
    if raw is None or not str(raw).strip():
        return None
    return Path(raw).expanduser()


@dataclass
class Settings:
    """Process settings loaded from environment variables."""

    server_name: str
    inventory_path: Path | None
    known_hosts_path: Path
    audit_log_path: Path | None
    environment: str

    # Resource ceilings. These are hard caps: an inventory entry or a tool
    # argument may lower them, never raise them.
    connect_timeout: int
    command_timeout: int
    tool_timeout: int
    snapshot_timeout: int
    snapshot_concurrency: int
    max_output_bytes: int
    max_response_bytes: int
    max_log_lines: int

    _warnings: list[str] = field(default_factory=list)

    @classmethod
    def from_env(cls) -> Settings:
        warnings: list[str] = []

        inventory_path = _env_path("NGINX_MCP_INVENTORY", None)
        if inventory_path is None:
            warnings.append(
                "NGINX_MCP_INVENTORY is not set — no targets are configured and every "
                "server-scoped tool will return PolicyRejected."
            )
        elif not inventory_path.exists():
            warnings.append(f"Inventory file not found: {inventory_path}")

        known_hosts = _env_path("NGINX_MCP_KNOWN_HOSTS", "~/.ssh/known_hosts")
        assert known_hosts is not None  # default is non-empty
        if not known_hosts.exists():
            warnings.append(
                f"known_hosts file not found: {known_hosts}. Strict host-key verification "
                "will reject every connection until it is populated."
            )

        return cls(
            server_name=os.environ.get("MCP_SERVER_NAME", "nginx-mcp-server"),
            inventory_path=inventory_path,
            known_hosts_path=known_hosts,
            audit_log_path=_env_path(
                "NGINX_MCP_AUDIT_LOG_PATH", "/data/audit/nginx-mcp-audit.jsonl"
            ),
            environment=os.environ.get("NGINX_MCP_ENVIRONMENT", "production"),
            connect_timeout=_env_int("NGINX_MCP_CONNECT_TIMEOUT", 10),
            command_timeout=_env_int("NGINX_MCP_COMMAND_TIMEOUT", 20),
            tool_timeout=_env_int("NGINX_MCP_TOOL_TIMEOUT", 60),
            snapshot_timeout=_env_int("NGINX_MCP_SNAPSHOT_TIMEOUT", 90),
            snapshot_concurrency=max(1, _env_int("NGINX_MCP_SNAPSHOT_CONCURRENCY", 3)),
            max_output_bytes=_env_int("NGINX_MCP_MAX_OUTPUT_BYTES", 262_144),
            # Anthropic's guidance puts a ~25k-token budget on one tool result;
            # 400 KB of JSON is comfortably past it.
            max_response_bytes=_env_int("NGINX_MCP_MAX_RESPONSE_BYTES", 400_000),
            max_log_lines=_env_int("NGINX_MCP_MAX_LOG_LINES", 2000),
            _warnings=warnings,
        )

    def log_summary(self) -> None:
        logger.info(
            "nginx-mcp-server config: inventory=%s known_hosts=%s env=%s "
            "timeouts(connect=%ds command=%ds tool=%ds snapshot=%ds) "
            "limits(output=%dB response=%dB log_lines=%d)",
            self.inventory_path,
            self.known_hosts_path,
            self.environment,
            self.connect_timeout,
            self.command_timeout,
            self.tool_timeout,
            self.snapshot_timeout,
            self.max_output_bytes,
            self.max_response_bytes,
            self.max_log_lines,
        )
        for warning in self._warnings:
            logger.warning("config: %s", warning)


settings = Settings.from_env()


def reload_settings() -> Settings:
    """Re-read the environment. Used by tests, never on a hot path."""
    global settings
    settings = Settings.from_env()
    return settings
