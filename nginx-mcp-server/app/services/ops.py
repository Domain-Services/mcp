"""The fixed diagnostic operation table.

This module is the entire command surface of the server. Two invariants:

1. **No client string ever becomes command text.** A client picks an operation
   by name from this table and supplies parameters that are integers, enum
   members, or identifiers that must already exist in the inventory. Values that
   do reach a command line (a log path, a certificate path, an approved upstream
   host) come from the inventory or from a policy check, and are passed as
   *positional arguments* to a fixed ``sh -c`` script — never interpolated into
   it — and shell-quoted on top.
2. **Nothing here mutates.** There is no reload, no restart, no signal, no
   write, no chmod, no package operation, and no way to compose one. The
   dispatcher on the target (``deploy/dispatcher/nginx-diag-dispatch``) enforces
   the same list independently, so a bug here still cannot become a write.

``nginx -t`` and ``nginx -T`` are *not* side-effect free and are not described
as such: they parse the configuration, which opens every included file and
every referenced certificate, and may create or touch the paths nginx would use
(for example an ``access_log`` target that does not yet exist). They do not
reload or restart the running service, and they do not change configuration
content. See README "Read-only: what that does and does not mean".
"""

from __future__ import annotations

import logging
import re
import shlex
from collections.abc import Callable
from dataclasses import dataclass

from app.core.errors import ErrorCode, NginxMcpError, PolicyError
from app.inventory import (
    ServerEntry,
    path_within_roots,
    validate_absolute_path,
    validate_hostname,
    validate_http_path,
    validate_port,
)
from app.services.result import CommandResult

logger = logging.getLogger(__name__)

# Paths that are never read, whatever an inventory or a discovered config says.
# `ssl_certificate_key` values land here, and so does anything that looks like
# key material or an authentication database.
_NEVER_READ = re.compile(
    r"(?i)(\.key$|_key$|\.pem\.key$|/private/|privkey|\.p12$|\.pfx$|id_rsa|id_ecdsa|"
    r"id_ed25519|\.htpasswd|shadow$|authorized_keys)"
)

# `--since` for journalctl: a small, closed grammar, not free text.
_SINCE_RE = re.compile(
    r"\A("
    r"\d{4}-\d{2}-\d{2}( \d{2}:\d{2}(:\d{2})?)?"
    r"|\d{1,4} (second|sec|minute|min|hour|day|week|month)s? ago"
    r"|today|yesterday"
    r")\Z"
)


@dataclass(frozen=True)
class OpSpec:
    """One fixed operation.

    ``args`` maps validated parameters to the positional arguments the operation
    takes. ``argv`` builds the direct-mode command from those arguments.
    ``privileged`` routes the operation through the sudo wrapper when the
    inventory says the diagnostic account needs it.
    """

    name: str
    args: Callable[[ServerEntry, dict], list[str]]
    argv: Callable[[ServerEntry, list[str]], list[str]]
    privileged: bool = False
    requires: tuple[str, ...] = ()
    description: str = ""


def _no_args(server: ServerEntry, params: dict) -> list[str]:
    return []


# ---------------------------------------------------------------------------
# Parameter validation — every function here is a trust boundary
# ---------------------------------------------------------------------------

def _or_default(value, default):
    return default if value is None else value


def _bounded_int(value, lo: int, hi: int, what: str) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise NginxMcpError(ErrorCode.INVALID_INPUT, f"{what}: must be an integer") from None
    return max(lo, min(number, hi))


def _validate_readable_path(server: ServerEntry, path: str, roots: tuple[str, ...], what: str) -> str:
    """A path may be read only if it is absolute, inside an approved root, and
    does not look like key material. Symlink resolution happens on the host
    (``resolve_path``) and the result is re-checked before any read."""
    try:
        clean = validate_absolute_path(path, what)
    except Exception as exc:
        raise PolicyError(f"{what}: {exc}", server.id) from None
    if _NEVER_READ.search(clean):
        raise PolicyError(
            f"{what}: {clean!r} looks like private key or authentication material and is "
            "never read by this server.",
            server.id,
        )
    if not roots:
        raise PolicyError(
            f"{what}: no approved roots are configured on {server.id!r}, so no path may be read.",
            server.id,
        )
    if not path_within_roots(clean, roots):
        raise PolicyError(
            f"{what}: {clean!r} is outside the approved roots {list(roots)} on {server.id!r}.",
            server.id,
        )
    return clean


def _log_args(server: ServerEntry, params: dict) -> list[str]:
    source = server.log_source(params["log_id"])
    if source.kind == "journal":
        raise PolicyError(f"Log source {source.id!r} is a journal unit, not a file", server.id)
    assert source.path is not None
    # `None` means "unset", not "zero": a caller that omits the bound gets the
    # configured ceiling rather than an InvalidInput error.
    max_bytes = _bounded_int(
        _or_default(params.get("max_bytes"), server.limits.max_log_bytes),
        1024, server.limits.max_log_bytes, "max_bytes",
    )
    max_lines = _bounded_int(
        _or_default(params.get("max_lines"), 200), 1, server.limits.max_log_lines, "max_lines"
    )
    # The log path came from the inventory, so it is approved by definition; it
    # is still re-validated here so a future inventory change cannot smuggle a
    # traversal or a key file through.
    path = _validate_readable_path(server, source.path, (source.path,), "log path")
    return [str(max_bytes), str(max_lines), path]


def _journal_args(server: ServerEntry, params: dict) -> list[str]:
    source = server.log_source(params["log_id"])
    if source.kind != "journal":
        raise PolicyError(f"Log source {source.id!r} is a file, not a journal unit", server.id)
    lines = _bounded_int(
        _or_default(params.get("max_lines"), 200), 1, server.limits.max_log_lines, "max_lines"
    )
    since = str(params.get("since") or "1 hour ago")
    if not _SINCE_RE.match(since):
        raise NginxMcpError(
            ErrorCode.INVALID_INPUT,
            "since: must be 'YYYY-MM-DD[ HH:MM[:SS]]', 'N minutes|hours|days ago', "
            f"'today' or 'yesterday' — got {since!r}",
            server.id,
        )
    assert source.unit is not None
    return [source.unit, str(lines), _since_wire_token(since)]


def _since_wire_token(since: str) -> str:
    """Collapse a validated ``since`` into a single space-free token.

    The dispatcher parses ``$SSH_ORIGINAL_COMMAND`` by shell word-splitting, so
    an argument containing a space arrives as several arguments and the operation
    no longer matches its own arity. Rather than teach the dispatcher to reassemble
    quoted arguments — which means running a shell over client-influenced text —
    the wire format simply has no spaces in it. The dispatcher expands the token
    back into what journalctl wants.
    """
    relative = re.match(
        r"\A(\d{1,4}) (second|sec|minute|min|hour|day|week|month)s? ago\Z", since
    )
    if relative:
        unit = {
            "second": "s", "sec": "s", "minute": "min", "min": "min",
            "hour": "h", "day": "d", "week": "w", "month": "month",
        }[relative.group(2)]
        return f"-{relative.group(1)}{unit}"
    # "YYYY-MM-DD HH:MM[:SS]" -> ISO-ish with a T the dispatcher swaps back.
    return since.replace(" ", "T")


def _cert_args(server: ServerEntry, params: dict) -> list[str]:
    path = str(params.get("path", ""))
    roots = server.certificate_roots + server.nginx.config_roots
    return [_validate_readable_path(server, path, roots, "certificate path")]


def _resolve_args(server: ServerEntry, params: dict) -> list[str]:
    path = str(params.get("path", ""))
    roots = server.certificate_roots + server.nginx.config_roots
    return [_validate_readable_path(server, path, roots, "path")]


def _probe_host_args(server: ServerEntry, params: dict) -> list[str]:
    upstream = server.upstream(params["upstream_id"])
    return [validate_hostname(upstream.host, "upstream host")]


def _probe_hostport_args(server: ServerEntry, params: dict) -> list[str]:
    upstream = server.upstream(params["upstream_id"])
    port = validate_port(params.get("port", upstream.ports[0]), "port")
    if port not in upstream.ports:
        raise PolicyError(
            f"Port {port} is not approved for upstream {upstream.id!r} "
            f"(approved: {list(upstream.ports)})",
            server.id,
        )
    timeout = _bounded_int(
        _or_default(params.get("timeout"), 5), 1, server.limits.command_timeout, "timeout"
    )
    return [validate_hostname(upstream.host, "upstream host"), str(port), str(timeout)]


def _probe_http_args(server: ServerEntry, params: dict) -> list[str]:
    upstream = server.upstream(params["upstream_id"])
    if "http" not in upstream.allow:
        raise PolicyError(
            f"HTTP probing is not enabled for upstream {upstream.id!r}. Even a GET can "
            "trigger application behaviour, so it must be enabled per destination.",
            server.id,
        )
    port = validate_port(params.get("port", upstream.ports[0]), "port")
    if port not in upstream.ports:
        raise PolicyError(
            f"Port {port} is not approved for upstream {upstream.id!r}", server.id
        )
    path = validate_http_path(str(params.get("path", upstream.http_paths[0])))
    if path not in upstream.http_paths:
        raise PolicyError(
            f"Path {path!r} is not in the approved http.paths for upstream "
            f"{upstream.id!r} ({list(upstream.http_paths)})",
            server.id,
        )
    scheme = str(params.get("scheme", "https")).lower()
    if scheme not in {"http", "https"}:
        raise PolicyError(f"scheme: must be http or https, got {scheme!r}", server.id)
    timeout = _bounded_int(
        _or_default(params.get("timeout"), 5), 1, server.limits.command_timeout, "timeout"
    )
    host = validate_hostname(upstream.host, "upstream host")
    url = f"{scheme}://{host}:{port}{path}"
    return [upstream.http_method, url, str(timeout)]


# ---------------------------------------------------------------------------
# Command builders — direct mode
# ---------------------------------------------------------------------------

_CAPABILITY_SCRIPT = (
    'for b in nginx systemctl service ss netstat ps openssl curl getent '
    'journalctl tail stat readlink timeout bash; do '
    'if command -v "$b" >/dev/null 2>&1; then echo "bin:$b=yes"; else echo "bin:$b=no"; fi; done; '
    'echo "uname:$(uname -sr)"; '
    '. /etc/os-release 2>/dev/null && echo "os:$PRETTY_NAME"; '
    'if [ -d /run/systemd/system ]; then echo "init:systemd"; else echo "init:other"; fi'
)

_TAIL_SCRIPT = 'tail -c "$1" -- "$3" 2>/dev/null | tail -n "$2"'
_RESOLVE_SCRIPT = (
    'p=$(readlink -f -- "$1") || exit 3; '
    'printf "resolved:%s\\n" "$p"; '
    'stat -c "stat:%U %G %a %F" -- "$p" 2>/dev/null || echo "stat:unavailable"'
)
_CERT_INFO_SCRIPT = (
    'openssl x509 -in "$1" -noout -subject -issuer -startdate -enddate -serial '
    '-fingerprint -sha256 -ext subjectAltName,basicConstraints,keyUsage 2>&1'
)
_CERT_CHAIN_SCRIPT = (
    'openssl crl2pkcs7 -nocrl -certfile "$1" 2>/dev/null '
    '| openssl pkcs7 -print_certs -noout 2>/dev/null'
)
_TLS_SCRIPT = (
    'openssl s_client -connect "$1:$2" -servername "$1" '
    '-showcerts </dev/null 2>&1 | head -c 32768'
)
_HTTP_SCRIPT = (
    'curl -sS -o /dev/null -D - --max-redirs 0 --max-time "$3" -X "$1" '
    '-w "\\ncurl_status:%{http_code} time:%{time_total} redirects:%{num_redirects} '
    'tlsverify:%{ssl_verify_result} remote:%{remote_ip}:%{remote_port}\\n" -- "$2" 2>&1'
)


def _sh(script: str, args: list[str]) -> list[str]:
    """``sh -c SCRIPT _ arg1 arg2`` — arguments are positional, never inlined."""
    return ["sh", "-c", script, "_", *args]


def _service_argv(server: ServerEntry, args: list[str]) -> list[str]:
    name = server.nginx.service_name
    manager = server.nginx.service_manager
    if manager == "systemd":
        return _sh(
            'systemctl show "$1" --no-pager '
            '--property=LoadState,ActiveState,SubState,MainPID,ExecMainStartTimestamp,'
            'NRestarts,FragmentPath 2>&1',
            [name],
        )
    if manager in {"sysv", "openrc"}:
        return _sh('service "$1" status 2>&1 || true', [name])
    # auto: try systemd, fall back to the init-agnostic answer rather than
    # pretending a non-systemd host has no service.
    return _sh(
        'if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then '
        'systemctl show "$1" --no-pager --property=LoadState,ActiveState,SubState,MainPID,'
        'ExecMainStartTimestamp,NRestarts,FragmentPath 2>&1; '
        'elif command -v service >/dev/null 2>&1; then '
        'echo "manager:sysv"; service "$1" status 2>&1 || true; '
        'else echo "manager:none"; fi',
        [name],
    )


OPS: dict[str, OpSpec] = {
    "capabilities": OpSpec(
        name="capabilities",
        args=_no_args,
        argv=lambda s, a: _sh(_CAPABILITY_SCRIPT, []),
        description="Which diagnostic binaries and which init system this host has",
    ),
    "nginx_version": OpSpec(
        name="nginx_version",
        args=_no_args,
        # -V writes to stderr; 2>&1 keeps it in one stream for the parser.
        argv=lambda s, a: _sh('"$1" -V 2>&1', [s.nginx.binary]),
        requires=("nginx",),
        description="nginx -V: version, build arguments, compiled modules",
    ),
    "nginx_dump_config": OpSpec(
        name="nginx_dump_config",
        args=_no_args,
        argv=lambda s, a: _sh('"$1" -T 2>&1', [s.nginx.binary]),
        privileged=True,
        requires=("nginx",),
        description="nginx -T: effective configuration with source-file markers",
    ),
    "nginx_test_config": OpSpec(
        name="nginx_test_config",
        args=_no_args,
        argv=lambda s, a: _sh('"$1" -t 2>&1', [s.nginx.binary]),
        privileged=True,
        requires=("nginx",),
        description="nginx -t: syntax and semantic check of the active configuration",
    ),
    "service_status": OpSpec(
        name="service_status",
        args=_no_args,
        argv=_service_argv,
        description="Service state from systemd, SysV, or neither",
    ),
    "process_list": OpSpec(
        name="process_list",
        args=_no_args,
        argv=lambda s, a: ["ps", "-eo", "pid,ppid,user,stat,etimes,rss,args"],
        requires=("ps",),
        description="Full process table; nginx rows are selected locally",
    ),
    "listening_sockets": OpSpec(
        name="listening_sockets",
        args=_no_args,
        argv=lambda s, a: _sh(
            'if command -v ss >/dev/null 2>&1; then ss -lntupH 2>/dev/null; '
            'else netstat -lntup 2>/dev/null; fi',
            [],
        ),
        description="Listening TCP sockets with owning process where permitted",
    ),
    "tail_log": OpSpec(
        name="tail_log",
        args=_log_args,
        argv=lambda s, a: _sh(_TAIL_SCRIPT, a),
        privileged=True,
        requires=("tail",),
        description="Last N bytes then last M lines of an approved log file",
    ),
    "journal": OpSpec(
        name="journal",
        args=_journal_args,
        argv=lambda s, a: _sh(
            'journalctl -u "$1" -n "$2" --since "$3" --no-pager -o short-iso 2>&1', a
        ),
        privileged=True,
        requires=("journalctl",),
        description="Bounded journal slice for the approved unit",
    ),
    "resolve_path": OpSpec(
        name="resolve_path",
        args=_resolve_args,
        argv=lambda s, a: _sh(_RESOLVE_SCRIPT, a),
        description="readlink -f plus ownership/mode, to re-check a path after symlinks",
    ),
    "cert_info": OpSpec(
        name="cert_info",
        args=_cert_args,
        argv=lambda s, a: _sh(_CERT_INFO_SCRIPT, a),
        privileged=True,
        requires=("openssl",),
        description="Public certificate metadata via openssl x509 -noout",
    ),
    "cert_chain": OpSpec(
        name="cert_chain",
        args=_cert_args,
        argv=lambda s, a: _sh(_CERT_CHAIN_SCRIPT, a),
        privileged=True,
        requires=("openssl",),
        description="Subjects/issuers of every certificate in a bundle file",
    ),
    "probe_dns": OpSpec(
        name="probe_dns",
        args=_probe_host_args,
        argv=lambda s, a: _sh('getent ahosts "$1" 2>&1', a),
        requires=("getent",),
        description="Forward resolution of an approved upstream from the nginx host",
    ),
    "probe_tcp": OpSpec(
        name="probe_tcp",
        args=_probe_hostport_args,
        argv=lambda s, a: _sh(
            'timeout "$3" bash -c \'exec 3<>/dev/tcp/"$0"/"$1"\' "$1" "$2" '
            '&& echo "tcp:open" || echo "tcp:closed_or_filtered"',
            a,
        ),
        requires=("bash", "timeout"),
        description="TCP connect to an approved upstream port",
    ),
    "probe_tls": OpSpec(
        name="probe_tls",
        args=_probe_hostport_args,
        argv=lambda s, a: _sh('timeout "$3" sh -c ' + shlex.quote(_TLS_SCRIPT) + ' _ "$1" "$2"', a),
        requires=("openssl", "timeout"),
        description="TLS handshake and chain verification against an approved upstream",
    ),
    "probe_http": OpSpec(
        name="probe_http",
        args=_probe_http_args,
        argv=lambda s, a: _sh(_HTTP_SCRIPT, a),
        requires=("curl",),
        description="Single non-following HTTP request to an explicitly approved path",
    ),
}


def op_names() -> list[str]:
    return sorted(OPS)


def build_command(server: ServerEntry, op_name: str, **params) -> str:
    """Validate parameters and compose the exact command string.

    Separated from execution so the composition — the security-critical half —
    is testable without an SSH transport. Raises ``NginxMcpError`` /
    ``PolicyError``; never returns a partially validated command.
    """
    spec = OPS.get(op_name)
    if spec is None:
        # Unreachable from a client — tools name operations literally — but a
        # typo in this package must fail loudly rather than build a command.
        raise NginxMcpError(ErrorCode.UNSUPPORTED, f"Unknown operation {op_name!r}", server.id)

    args = spec.args(server, params)
    for arg in args:
        if "\x00" in arg or "\n" in arg or "\r" in arg:
            raise PolicyError(f"{op_name}: argument contains a control character", server.id)

    if server.ssh.mode == "dispatcher":
        # The forced command on the target parses exactly this: an op name and
        # its positional arguments. No shell text crosses the wire at all.
        command = shlex.join([spec.name, *args])
    else:
        argv = spec.argv(server, args)
        if spec.privileged and server.nginx.privilege == "sudo_wrapper":
            assert server.nginx.wrapper is not None
            argv = ["sudo", "-n", server.nginx.wrapper, spec.name, *args]
        command = shlex.join(argv)

    return command


def run_op(server: ServerEntry, op_name: str, timeout: int | None = None, **params) -> CommandResult:
    """Compose the command for *op_name* and execute it on *server*."""
    from app.services import ssh  # deferred: paramiko is needed to run, not to compose

    command = build_command(server, op_name, **params)
    logger.debug(
        "running op",
        extra={"event": "op", "op": op_name, "server_id": server.id, "mode": server.ssh.mode},
    )
    return ssh.run(server, command, timeout=timeout)


def classify_failure(result: CommandResult, server: ServerEntry, what: str) -> NginxMcpError | None:
    """Map a non-zero exit to the error taxonomy.

    The distinction that matters most to an agent: "not there" versus "you are
    not allowed to look". Guessing between them is how a troubleshooting agent
    concludes a log is empty when it simply could not open it.
    """
    if result.ok:
        return None
    blob = f"{result.stderr}\n{result.stdout}".lower()
    if "permission denied" in blob or "not permitted" in blob or "sudo:" in blob:
        return NginxMcpError(
            ErrorCode.ACCESS_DENIED,
            f"{what}: the diagnostic account is not permitted to run this "
            f"(exit {result.exit_status}). Check the sudoers/wrapper setup in docs/SECURITY.md.",
            server.id,
        )
    if "no such file" in blob or "cannot open" in blob or "not found" in blob:
        if "command not found" in blob:
            return NginxMcpError(
                ErrorCode.UNSUPPORTED,
                f"{what}: a required binary is missing on {server.id}. "
                "Call get_nginx_info for this host's discovered capabilities.",
                server.id,
            )
        return NginxMcpError(
            ErrorCode.NOT_FOUND, f"{what}: path or object does not exist on {server.id}", server.id
        )
    if result.exit_status == 124 or "timed out" in blob:
        return NginxMcpError(ErrorCode.TIMEOUT, f"{what}: timed out on {server.id}", server.id)
    return NginxMcpError(
        ErrorCode.COULD_NOT_DETERMINE,
        f"{what}: exited {result.exit_status} on {server.id} without a recognised reason",
        server.id,
    )
