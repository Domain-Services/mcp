"""Operator-maintained inventory: the only source of targets and policy.

Nothing a client sends can add a target, a path, a credential or a probe
destination. A client sends a ``server_id`` and identifiers that must already
exist in here; everything else is rejected with ``PolicyRejected``.

The file is YAML; see ``examples/inventory.example.yaml`` for the full shape.
Credentials are referenced, never contained: an entry names a key file or an
environment variable, and this module refuses an inventory that inlines a
private key or a password.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import PurePosixPath

from app import config
from app.core.errors import ErrorCode, NginxMcpError, PolicyError
from app.core.redact import DEFAULT_SENSITIVE_QUERY_PARAMS

logger = logging.getLogger(__name__)

# Identifiers a client may send. Deliberately narrow: these travel into an
# inventory lookup, never into a command, but a narrow charset means a mistake
# in some future call site cannot become an injection.
ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
# RFC 1123 hostname, or an IP literal.
HOSTNAME_RE = re.compile(
    r"\A(?=.{1,253}\Z)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?\Z"
)

VALID_SERVICE_MANAGERS = {"systemd", "sysv", "openrc", "none", "auto"}
# Only two privilege modes exist. There is deliberately no "sudo nginx" mode:
# `sudo nginx` with client-influenced arguments is `sudo nginx -c /any/file`,
# which is arbitrary file read and a service restart away from a write.
VALID_PRIVILEGE_MODES = {"none", "sudo_wrapper"}
VALID_TRANSPORT_MODES = {"dispatcher", "direct"}
VALID_PROBES = {"dns", "tcp", "tls", "http"}
VALID_LOG_KINDS = {"access", "error", "journal"}

# Cloud metadata services. Refused unconditionally: an operator cannot approve
# these, because a "reach my upstream" probe pointed at one is a credential-theft
# primitive, not a diagnostic.
_METADATA_DENY_NETS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "169.254.169.254/32",   # AWS / GCP / Azure / OpenStack IMDS
        "169.254.170.2/32",     # ECS task metadata
        "fd00:ec2::254/128",    # AWS IMDSv6
        "100.100.100.200/32",   # Alibaba
        "192.0.0.192/32",       # Oracle
    )
)
_METADATA_DENY_NAMES = frozenset(
    {"metadata.google.internal", "metadata.goog", "instance-data", "metadata"}
)

# Keys an inventory must never contain: credentials live outside the file.
_FORBIDDEN_CREDENTIAL_KEYS = frozenset({"password", "passphrase", "private_key", "key_data"})


class InventoryError(Exception):
    """The inventory file itself is invalid. Fails at load, not at call time."""


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CredentialRef:
    """A pointer to a credential, never the credential."""

    type: str  # ssh_key_file | ssh_agent
    path: str | None = None
    env: str | None = None

    def resolve_key_path(self) -> str | None:
        if self.type == "ssh_agent":
            return None
        if self.env:
            value = os.environ.get(self.env)
            if not value:
                raise NginxMcpError(
                    ErrorCode.POLICY_REJECTED,
                    f"Credential environment variable {self.env} is unset",
                )
            return value
        return self.path


@dataclass(frozen=True)
class SshConfig:
    hostname: str
    port: int
    username: str
    credential: CredentialRef
    known_hosts_path: str | None
    host_key_fingerprints: tuple[str, ...]
    mode: str  # dispatcher | direct


@dataclass(frozen=True)
class LogSource:
    id: str
    kind: str          # access | error | journal
    path: str | None   # None for journal
    unit: str | None   # journal only
    format: str        # combined | a log_format directive body | json


@dataclass(frozen=True)
class UpstreamPolicy:
    id: str
    host: str
    ports: tuple[int, ...]
    allow: tuple[str, ...]           # subset of VALID_PROBES
    http_paths: tuple[str, ...]      # exact paths permitted for an HTTP probe
    http_method: str                 # always GET or HEAD
    expected_addresses: tuple[str, ...]  # optional pinning of resolved IPs

    def allows(self, probe: str) -> bool:
        return probe in self.allow


@dataclass(frozen=True)
class Limits:
    connect_timeout: int
    command_timeout: int
    tool_timeout: int
    max_output_bytes: int
    max_log_lines: int
    max_log_bytes: int


@dataclass(frozen=True)
class NginxPaths:
    binary: str
    config_roots: tuple[str, ...]
    service_name: str
    service_manager: str
    privilege: str
    wrapper: str | None


@dataclass(frozen=True)
class ServerEntry:
    id: str
    description: str
    ssh: SshConfig
    nginx: NginxPaths
    logs: tuple[LogSource, ...]
    certificate_roots: tuple[str, ...]
    upstreams: tuple[UpstreamPolicy, ...]
    limits: Limits
    sensitive_query_params: tuple[str, ...]

    # -- lookups -----------------------------------------------------------

    def log_source(self, log_id: str) -> LogSource:
        for source in self.logs:
            if source.id == log_id:
                return source
        raise PolicyError(
            f"Log source {log_id!r} is not approved on {self.id!r}. "
            f"Approved: {[s.id for s in self.logs] or 'none'}",
            self.id,
        )

    def upstream(self, upstream_id: str) -> UpstreamPolicy:
        for upstream in self.upstreams:
            if upstream.id == upstream_id:
                return upstream
        raise PolicyError(
            f"Upstream {upstream_id!r} is not approved on {self.id!r}. "
            f"Approved: {[u.id for u in self.upstreams] or 'none'}",
            self.id,
        )

    def public_metadata(self) -> dict:
        """What ``list_servers`` may show. No hostname, no username, no credential.

        Connection details are omitted on purpose: a client never needs them —
        it addresses a target by ``id`` — and publishing the SSH endpoint of every
        nginx host in the estate through a tool catalogue is free reconnaissance.
        """
        return {
            "server_id": self.id,
            "description": self.description,
            "service_name": self.nginx.service_name,
            "service_manager": self.nginx.service_manager,
            "config_roots": list(self.nginx.config_roots),
            "log_sources": [
                {"id": s.id, "kind": s.kind, "format": s.format} for s in self.logs
            ],
            "approved_upstreams": [
                {
                    "id": u.id,
                    "ports": list(u.ports),
                    "probes": list(u.allow),
                    "http_enabled": "http" in u.allow,
                }
                for u in self.upstreams
            ],
            "transport_mode": self.ssh.mode,
        }


@dataclass
class Inventory:
    servers: dict[str, ServerEntry] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def get(self, server_id: str) -> ServerEntry:
        if not isinstance(server_id, str) or not ID_RE.match(server_id):
            raise NginxMcpError(
                ErrorCode.INVALID_INPUT,
                "server_id must be 1-64 chars of [A-Za-z0-9._-] starting alphanumeric",
            )
        entry = self.servers.get(server_id)
        if entry is None:
            raise NginxMcpError(
                ErrorCode.NOT_FOUND,
                f"Unknown server_id {server_id!r}. Call list_servers for configured targets.",
                server_id,
            )
        return entry


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------

def validate_absolute_path(value: str, what: str) -> str:
    """Absolute, normalised, no traversal, no NUL, no shell metacharacters.

    These paths come from the inventory (operator-controlled) but they end up in
    a command line, so they are validated at load time rather than trusted.
    """
    if not isinstance(value, str) or not value:
        raise InventoryError(f"{what}: must be a non-empty string")
    if "\x00" in value or "\n" in value or "\r" in value:
        raise InventoryError(f"{what}: contains a control character")
    if not value.startswith("/"):
        raise InventoryError(f"{what}: must be an absolute path, got {value!r}")
    parts = PurePosixPath(value).parts
    if ".." in parts:
        raise InventoryError(f"{what}: must not contain '..' ({value!r})")
    normalised = str(PurePosixPath(value))
    if normalised != value.rstrip("/") and normalised != value:
        raise InventoryError(f"{what}: must be normalised, e.g. {normalised!r}")
    return normalised


def path_within_roots(path: str, roots: tuple[str, ...]) -> bool:
    """True when *path* lies inside one of *roots* (textual, pre-resolution).

    A remote symlink can still point outside a root, so this is only half the
    check — ``app/services/ops.py`` resolves the path on the host with
    ``readlink -f`` and re-runs this against the resolved value before reading.
    """
    try:
        candidate = PurePosixPath(validate_absolute_path(path, "path"))
    except InventoryError:
        return False
    for root in roots:
        root_path = PurePosixPath(root)
        if candidate == root_path or root_path in candidate.parents:
            return True
    return False


def validate_hostname(value: str, what: str = "hostname") -> str:
    """Hostname or IP literal, strictly. Refuses metadata endpoints outright."""
    if not isinstance(value, str) or not value.strip():
        raise PolicyError(f"{what}: must be a non-empty string")
    host = value.strip().rstrip(".")
    if len(host) > 253:
        raise PolicyError(f"{what}: too long")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if not HOSTNAME_RE.match(host):
            raise PolicyError(f"{what}: {value!r} is not a valid hostname or IP") from None
        if host.lower() in _METADATA_DENY_NAMES:
            raise PolicyError(
                f"{what}: {host!r} is a cloud metadata endpoint and can never be probed"
            ) from None
        return host
    assert_not_metadata(address, what)
    return host


def assert_not_metadata(address: ipaddress._BaseAddress, what: str = "address") -> None:
    """Refuse link-local metadata services regardless of inventory approval.

    Private RFC1918 upstreams are legitimate and permitted — this denies only the
    instance-metadata addresses, which are never a real nginx upstream.
    """
    for net in _METADATA_DENY_NETS:
        if address.version == net.version and address in net:
            raise PolicyError(
                f"{what}: {address} is a cloud metadata endpoint and can never be probed"
            )


def validate_port(value, what: str = "port") -> int:
    try:
        port = int(value)
    except (TypeError, ValueError):
        raise PolicyError(f"{what}: must be an integer, got {value!r}") from None
    if not 1 <= port <= 65535:
        raise PolicyError(f"{what}: must be 1-65535, got {port}")
    return port


def validate_http_path(value: str) -> str:
    """An HTTP probe path: absolute, no host, no scheme, no CR/LF, no traversal."""
    if not isinstance(value, str) or not value.startswith("/"):
        raise PolicyError("http path: must start with '/'")
    if any(c in value for c in "\r\n\x00 \t"):
        raise PolicyError("http path: contains whitespace or a control character")
    if "//" in value or ".." in value:
        raise PolicyError("http path: must not contain '//' or '..'")
    if len(value) > 512:
        raise PolicyError("http path: too long")
    return value


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------

def _require(mapping: dict, key: str, what: str):
    if key not in mapping:
        raise InventoryError(f"{what}: missing required key {key!r}")
    return mapping[key]


def _reject_inline_credentials(node, where: str) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if str(key).lower() in _FORBIDDEN_CREDENTIAL_KEYS:
                raise InventoryError(
                    f"{where}: inventory must not contain {key!r} — reference a key file "
                    "or an environment variable instead (credential_ref)"
                )
            _reject_inline_credentials(value, f"{where}.{key}")
    elif isinstance(node, list):
        for i, value in enumerate(node):
            _reject_inline_credentials(value, f"{where}[{i}]")


def _parse_credential(raw: dict, where: str) -> CredentialRef:
    cred_type = str(_require(raw, "type", where))
    if cred_type not in {"ssh_key_file", "ssh_agent"}:
        raise InventoryError(f"{where}.type: must be ssh_key_file or ssh_agent")
    if cred_type == "ssh_agent":
        return CredentialRef(type=cred_type)
    path = raw.get("path")
    env = raw.get("env")
    if not path and not env:
        raise InventoryError(f"{where}: ssh_key_file needs 'path' or 'env'")
    if path:
        validate_absolute_path(str(path), f"{where}.path")
    return CredentialRef(type=cred_type, path=str(path) if path else None,
                         env=str(env) if env else None)


def _parse_limits(raw: dict, where: str) -> Limits:
    s = config.settings

    def bounded(key: str, ceiling: int) -> int:
        value = raw.get(key)
        if value is None:
            return ceiling
        try:
            value = int(value)
        except (TypeError, ValueError):
            raise InventoryError(f"{where}.{key}: must be an integer") from None
        if value < 1:
            raise InventoryError(f"{where}.{key}: must be >= 1")
        # An inventory may only tighten a global ceiling, never raise it.
        return min(value, ceiling)

    return Limits(
        connect_timeout=bounded("connect_timeout", s.connect_timeout),
        command_timeout=bounded("command_timeout", s.command_timeout),
        tool_timeout=bounded("tool_timeout", s.tool_timeout),
        max_output_bytes=bounded("max_output_bytes", s.max_output_bytes),
        max_log_lines=bounded("max_log_lines", s.max_log_lines),
        max_log_bytes=bounded("max_log_bytes", s.max_output_bytes),
    )


def _parse_log(raw: dict, where: str, config_roots: tuple[str, ...]) -> LogSource:
    log_id = str(_require(raw, "id", where))
    if not ID_RE.match(log_id):
        raise InventoryError(f"{where}.id: invalid identifier {log_id!r}")
    kind = str(raw.get("kind", "access"))
    if kind not in VALID_LOG_KINDS:
        raise InventoryError(f"{where}.kind: must be one of {sorted(VALID_LOG_KINDS)}")
    path = unit = None
    if kind == "journal":
        unit = str(raw.get("unit") or "nginx")
        if not re.match(r"\A[A-Za-z0-9@._-]{1,64}\Z", unit):
            raise InventoryError(f"{where}.unit: invalid systemd unit name {unit!r}")
    else:
        path = validate_absolute_path(str(_require(raw, "path", where)), f"{where}.path")
    return LogSource(
        id=log_id,
        kind=kind,
        path=path,
        unit=unit,
        format=str(raw.get("format", "combined")),
    )


def _parse_upstream(raw: dict, where: str) -> UpstreamPolicy:
    upstream_id = str(_require(raw, "id", where))
    if not ID_RE.match(upstream_id):
        raise InventoryError(f"{where}.id: invalid identifier {upstream_id!r}")
    host = validate_hostname(str(_require(raw, "host", where)), f"{where}.host")

    ports_raw = raw.get("ports") or []
    if not isinstance(ports_raw, list) or not ports_raw:
        raise InventoryError(f"{where}.ports: must be a non-empty list")
    ports = tuple(validate_port(p, f"{where}.ports") for p in ports_raw)

    allow_raw = raw.get("allow") or ["dns", "tcp"]
    allow = tuple(str(a).lower() for a in allow_raw)
    unknown = set(allow) - VALID_PROBES
    if unknown:
        raise InventoryError(f"{where}.allow: unknown probe types {sorted(unknown)}")

    http_cfg = raw.get("http") or {}
    http_paths: tuple[str, ...] = ()
    http_method = "GET"
    if "http" in allow:
        # HTTP probing is off unless the operator both listed it in `allow` AND
        # supplied an explicit path list: even a GET can trigger application
        # behaviour (a webhook, a counter, a cache fill), so it is never implied.
        paths = http_cfg.get("paths")
        if not isinstance(paths, list) or not paths:
            raise InventoryError(
                f"{where}: allow includes 'http' but http.paths is missing. "
                "HTTP probing requires an explicit list of approved paths."
            )
        http_paths = tuple(validate_http_path(str(p)) for p in paths)
        http_method = str(http_cfg.get("method", "GET")).upper()
        if http_method not in {"GET", "HEAD"}:
            raise InventoryError(f"{where}.http.method: must be GET or HEAD")

    expected = tuple(str(a) for a in (raw.get("expected_addresses") or []))
    for address in expected:
        try:
            assert_not_metadata(ipaddress.ip_address(address), f"{where}.expected_addresses")
        except ValueError:
            raise InventoryError(
                f"{where}.expected_addresses: {address!r} is not an IP address"
            ) from None

    return UpstreamPolicy(
        id=upstream_id,
        host=host,
        ports=ports,
        allow=allow,
        http_paths=http_paths,
        http_method=http_method,
        expected_addresses=expected,
    )


def _parse_server(raw: dict, defaults: dict) -> ServerEntry:
    server_id = str(_require(raw, "id", "server"))
    if not ID_RE.match(server_id):
        raise InventoryError(f"server.id: invalid identifier {server_id!r}")
    where = f"servers[{server_id}]"
    _reject_inline_credentials(raw, where)

    ssh_defaults = defaults.get("ssh") or {}
    ssh_raw = {**ssh_defaults, **(_require(raw, "ssh", where) or {})}
    mode = str(ssh_raw.get("mode", "dispatcher")).lower()
    if mode not in VALID_TRANSPORT_MODES:
        raise InventoryError(f"{where}.ssh.mode: must be one of {sorted(VALID_TRANSPORT_MODES)}")

    verification = str(ssh_raw.get("host_key_verification", "strict")).lower()
    if verification != "strict":
        # There is no non-strict mode. Accepting an unknown host key means
        # accepting a man-in-the-middle on a channel that carries a credential.
        raise InventoryError(
            f"{where}.ssh.host_key_verification: only 'strict' is supported "
            f"(got {verification!r})"
        )

    ssh = SshConfig(
        hostname=validate_hostname(str(_require(ssh_raw, "hostname", f"{where}.ssh")),
                                   f"{where}.ssh.hostname"),
        port=validate_port(ssh_raw.get("port", 22), f"{where}.ssh.port"),
        username=_validate_username(str(_require(ssh_raw, "username", f"{where}.ssh")), where),
        credential=_parse_credential(
            _require(ssh_raw, "credential_ref", f"{where}.ssh"), f"{where}.ssh.credential_ref"
        ),
        known_hosts_path=(
            str(ssh_raw["known_hosts_path"]) if ssh_raw.get("known_hosts_path") else None
        ),
        host_key_fingerprints=tuple(
            str(f) for f in (ssh_raw.get("host_key_fingerprints") or [])
        ),
        mode=mode,
    )

    nginx_defaults = defaults.get("nginx") or {}
    nginx_raw = {**nginx_defaults, **(raw.get("nginx") or {})}
    config_roots = tuple(
        validate_absolute_path(str(p), f"{where}.nginx.config_roots")
        for p in (nginx_raw.get("config_roots") or ["/etc/nginx"])
    )
    service_manager = str(nginx_raw.get("service_manager", "auto")).lower()
    if service_manager not in VALID_SERVICE_MANAGERS:
        raise InventoryError(
            f"{where}.nginx.service_manager: must be one of {sorted(VALID_SERVICE_MANAGERS)}"
        )
    privilege = str(nginx_raw.get("privilege", "none")).lower()
    if privilege not in VALID_PRIVILEGE_MODES:
        raise InventoryError(
            f"{where}.nginx.privilege: must be one of {sorted(VALID_PRIVILEGE_MODES)}"
        )
    wrapper = nginx_raw.get("wrapper")
    if privilege == "sudo_wrapper" and not wrapper:
        raise InventoryError(f"{where}.nginx: privilege=sudo_wrapper requires 'wrapper'")
    service_name = str(nginx_raw.get("service_name", "nginx"))
    if not re.match(r"\A[A-Za-z0-9@._-]{1,64}\Z", service_name):
        raise InventoryError(f"{where}.nginx.service_name: invalid {service_name!r}")

    nginx = NginxPaths(
        binary=validate_absolute_path(
            str(nginx_raw.get("binary", "/usr/sbin/nginx")), f"{where}.nginx.binary"
        ),
        config_roots=config_roots,
        service_name=service_name,
        service_manager=service_manager,
        privilege=privilege,
        wrapper=validate_absolute_path(str(wrapper), f"{where}.nginx.wrapper") if wrapper else None,
    )

    logs = tuple(
        _parse_log(entry, f"{where}.logs[{i}]", config_roots)
        for i, entry in enumerate(raw.get("logs") or [])
    )
    _assert_unique([log.id for log in logs], f"{where}.logs")

    upstreams = tuple(
        _parse_upstream(entry, f"{where}.upstreams[{i}]")
        for i, entry in enumerate(raw.get("upstreams") or [])
    )
    _assert_unique([u.id for u in upstreams], f"{where}.upstreams")

    certificate_roots = tuple(
        validate_absolute_path(str(p), f"{where}.certificate_roots")
        for p in (raw.get("certificate_roots") or defaults.get("certificate_roots") or [])
    )

    limits = _parse_limits(
        {**(defaults.get("limits") or {}), **(raw.get("limits") or {})}, f"{where}.limits"
    )

    sensitive = tuple(
        str(p) for p in (
            raw.get("sensitive_query_params")
            or defaults.get("sensitive_query_params")
            or DEFAULT_SENSITIVE_QUERY_PARAMS
        )
    )

    return ServerEntry(
        id=server_id,
        description=str(raw.get("description", "")),
        ssh=ssh,
        nginx=nginx,
        logs=logs,
        certificate_roots=certificate_roots,
        upstreams=upstreams,
        limits=limits,
        sensitive_query_params=sensitive,
    )


def _validate_username(value: str, where: str) -> str:
    if not re.match(r"\A[a-z_][a-z0-9_-]{0,31}\Z", value):
        raise InventoryError(f"{where}.ssh.username: invalid POSIX username {value!r}")
    return value


def _assert_unique(ids: list[str], where: str) -> None:
    seen = set()
    for value in ids:
        if value in seen:
            raise InventoryError(f"{where}: duplicate id {value!r}")
        seen.add(value)


def load_inventory(path=None) -> Inventory:
    """Parse and validate the inventory file. Raises InventoryError on any problem."""
    # Imported here, not at module scope, so the validators in this module —
    # which are the policy boundary and carry most of the security tests — can be
    # exercised without the YAML parser present.
    import yaml

    path = path or config.settings.inventory_path
    if path is None:
        return Inventory(warnings=["No inventory configured (NGINX_MCP_INVENTORY unset)"])
    try:
        with open(path, encoding="utf-8") as handle:
            raw_text = handle.read()
    except OSError as exc:
        raise InventoryError(f"Cannot read inventory {path}: {exc}") from None

    try:
        document = yaml.safe_load(raw_text) or {}
    except yaml.YAMLError as exc:
        raise InventoryError(f"Invalid YAML in {path}: {exc}") from None
    return build_inventory(document, str(path))


def build_inventory(document, path: str = "<memory>") -> Inventory:
    """Validate an already-parsed inventory mapping.

    Split out from file loading so the validation rules can be tested directly
    against a dict, without a YAML parser or a temp file.
    """
    if not isinstance(document, dict):
        raise InventoryError(f"{path}: top level must be a mapping")

    version = document.get("version", 1)
    if int(version) != 1:
        raise InventoryError(f"{path}: unsupported inventory version {version!r}")

    defaults = document.get("defaults") or {}
    servers_raw = document.get("servers")
    if not isinstance(servers_raw, list):
        raise InventoryError(f"{path}: 'servers' must be a list")

    inventory = Inventory()
    for entry in servers_raw:
        if not isinstance(entry, dict):
            raise InventoryError(f"{path}: each server must be a mapping")
        server = _parse_server(entry, defaults)
        if server.id in inventory.servers:
            raise InventoryError(f"{path}: duplicate server id {server.id!r}")
        inventory.servers[server.id] = server
        if not server.logs:
            inventory.warnings.append(
                f"{server.id}: no approved log sources — get_recent_logs and "
                "summarize_errors will return Unsupported"
            )
        if not server.certificate_roots:
            inventory.warnings.append(
                f"{server.id}: no certificate_roots — inspect_tls_certificate will "
                "only accept paths discovered in the effective config, and only if "
                "a root covers them"
            )
    return inventory


@lru_cache(maxsize=1)
def _cached_inventory(path_key: str, mtime: float) -> Inventory:
    return load_inventory(path_key)


def get_inventory() -> Inventory:
    """Load the inventory, re-reading it when the file changes on disk."""
    path = config.settings.inventory_path
    if path is None:
        return Inventory(warnings=["No inventory configured (NGINX_MCP_INVENTORY unset)"])
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        mtime = 0.0
    return _cached_inventory(str(path), mtime)


def clear_cache() -> None:
    _cached_inventory.cache_clear()
