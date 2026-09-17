"""Core NGINX inspection tools: info, status, config, config test, vhosts."""

from __future__ import annotations

import re

from app.core.envelope import envelope, err, paginate
from app.core.errors import ErrorCode, NginxMcpError
from app.inventory import ServerEntry
from app.services import discovery, nginx_parse, ops
from app.tools.base import guarded, redact_for
from app.tools.registry import expose

_VERSION = re.compile(r"nginx version:\s*(?P<value>.+)")
_BUILT_WITH = re.compile(r"built (?:with|by)\s*(?P<value>.+)")
_CONFIGURE = re.compile(r"configure arguments:\s*(?P<value>.+)")
_MODULE_ARG = re.compile(r"--with-(?P<name>[\w-]+_module)")
_DYNAMIC_ARG = re.compile(r"--add-dynamic-module=(?P<path>\S+)")
_PREFIX_ARG = re.compile(r"--(?P<key>prefix|conf-path|sbin-path|error-log-path|http-log-path|pid-path|modules-path)=(?P<value>\S+)")

_SYSTEMD_PROPERTY = re.compile(r"\A(?P<key>[A-Za-z]+)=(?P<value>.*)\Z")
_PS_ROW = re.compile(
    r"\A\s*(?P<pid>\d+)\s+(?P<ppid>\d+)\s+(?P<user>\S+)\s+(?P<stat>\S+)\s+"
    r"(?P<etimes>\d+)\s+(?P<rss>\d+)\s+(?P<args>.*)\Z"
)
# `ss -lntupH` prints a Netid column (tcp/udp) ahead of State whenever more than
# one protocol family is requested, which shifts every following field. Anchoring
# on the two numeric queue columns makes the row unambiguous either way — without
# it, Send-Q (nginx's listen backlog, 511) was being reported as a port number.
_SS_ROW = re.compile(
    r"\A(?:(?P<netid>tcp|udp|raw|unix|nl|p_raw|p_dgr)\s+)?"
    r"(?P<state>\S+)\s+(?P<recvq>\d+)\s+(?P<sendq>\d+)\s+"
    r"(?P<local>\S+)\s+(?P<peer>\S+)(?:\s+(?P<extra>.*))?\Z"
)
_LISTENING_STATES = {"LISTEN", "UNCONN"}


def register_nginx_tools(mcp) -> None:
    # -- get_nginx_info ----------------------------------------------------

    @mcp.tool
    @expose("get_nginx_info")
    @guarded("get_nginx_info")
    def get_nginx_info(server: ServerEntry) -> dict:
        """Report the NGINX build on a host and what diagnostics it supports.

        Returns the version, the compile-time `configure` arguments, the static
        and dynamic modules those arguments imply, the binary/config/log paths
        the build was compiled with, and a per-tool capability map discovered
        by probing for the binaries each diagnostic needs (`ss`, `openssl`,
        `journalctl`, and so on).

        Call this before assuming a diagnostic will work. A `false` entry in
        `data.capabilities.tools` means the host lacks the tooling — the
        matching tool will return `Unsupported` rather than invent a result,
        and this server will never install or chmod anything to make it work.

        Args:
            server_id: A target from `list_servers`.
        """
        result = ops.run_op(server, "nginx_version")
        failure = ops.classify_failure(result, server, "nginx -V")
        if failure is not None and not result.stdout.strip():
            raise failure

        text = result.stdout
        configure = _match(_CONFIGURE, text)
        modules = sorted({m.group("name") for m in _MODULE_ARG.finditer(configure or "")})
        dynamic = [m.group("path") for m in _DYNAMIC_ARG.finditer(configure or "")]
        compiled_paths = {
            m.group("key"): m.group("value") for m in _PREFIX_ARG.finditer(configure or "")
        }

        caps = discovery.capabilities(server)
        data = {
            "version": _match(_VERSION, text),
            "built_with": _match(_BUILT_WITH, text),
            "configure_arguments": configure,
            "modules": modules,
            "dynamic_modules": dynamic,
            "compiled_paths": compiled_paths,
            "inventory_paths": {
                "binary": server.nginx.binary,
                "config_roots": list(server.nginx.config_roots),
                "certificate_roots": list(server.certificate_roots),
                "service_name": server.nginx.service_name,
            },
            "capabilities": caps,
        }
        observations = [f"nginx version: {data['version'] or 'not reported'}"]
        limitations = []
        if not configure:
            limitations.append(
                "No 'configure arguments:' line in nginx -V output; module and compiled-path "
                "detail is unavailable for this build."
            )
        missing = [tool for tool, ok in caps["tools"].items() if not ok]
        if missing:
            limitations.append(f"Unavailable on this host for lack of tooling: {missing}")

        return envelope(
            data,
            server_id=server.id,
            operation="get_nginx_info",
            exit_status=result.exit_status,
            observations=observations,
            evidence=[{"operation": "nginx_version", "output": text[:2000]}],
            limitations=limitations,
            truncated=result.truncated,
        )

    # -- get_nginx_status --------------------------------------------------

    @mcp.tool
    @expose("get_nginx_status")
    @guarded("get_nginx_status")
    def get_nginx_status(server: ServerEntry) -> dict:
        """Report whether NGINX is running and what it is listening on.

        Three independent observations, each returned separately so a
        disagreement between them is visible rather than averaged away:
        the service-manager view, the process table (master and workers, with
        the master's PID and start time), and the listening TCP sockets.

        Non-systemd hosts are handled explicitly: a SysV or init-less host
        returns `service.manager` of `sysv` or `none` with `state: unknown`
        rather than a fabricated "inactive". Socket ownership is often only
        visible to root — when it is hidden, the socket is still listed and the
        missing owner is stated.

        Args:
            server_id: A target from `list_servers`.
        """
        errors: list[dict] = []
        observations: list[str] = []
        limitations: list[str] = []

        service = _service_state(server, errors, limitations)
        processes, master = _process_state(server, errors)
        sockets, socket_limits = _socket_state(server, errors)
        limitations.extend(socket_limits)

        if master:
            observations.append(
                f"NGINX master pid {master['pid']} running as {master['user']}, "
                f"up {master['uptime_seconds']}s, with {len(processes) - 1} worker process(es)."
            )
        elif not errors:
            observations.append("No NGINX master process is present in the process table.")

        # TCP only: a UDP row is not something NGINX "listens" on in the sense a
        # caller means when asking which ports are served.
        listening_ports = sorted(
            {
                s["port"]
                for s in sockets
                if s.get("port") and s.get("protocol") == "tcp"
                and s.get("state") in _LISTENING_STATES
            }
        )
        if listening_ports:
            observations.append(f"Listening on TCP port(s): {listening_ports}.")

        return envelope(
            {
                "service": service,
                "processes": processes,
                "master": master,
                "listening_sockets": sockets,
                "listening_ports": listening_ports,
            },
            server_id=server.id,
            operation="get_nginx_status",
            observations=observations,
            errors=errors,
            limitations=limitations
            + [
                "A process in the table and a socket in LISTEN state say NGINX is up and "
                "bound. Neither says it is serving correctly — check the error log and a "
                "virtual host's upstream for that."
            ],
        )

    # -- get_nginx_config --------------------------------------------------

    @mcp.tool
    @expose("get_nginx_config")
    @guarded("get_nginx_config")
    def get_nginx_config(
        server: ServerEntry,
        vhost_id: str | None = None,
        config_file: str | None = None,
        include_text: bool = False,
    ) -> dict:
        """Retrieve a bounded view of the effective NGINX configuration.

        Runs `nginx -T`, which is the configuration as NGINX actually resolved
        it — every `include` already expanded — and returns the list of source
        files with the directive counts and source line references found in
        each.

        Selection is by discovered identifier only. Pass `vhost_id` (from
        `list_virtual_hosts`) or `config_file` (a path that appeared in this
        dump) to get that slice of text. Arbitrary filesystem paths are
        rejected: this tool cannot be used to read a file NGINX does not
        reference.

        Text is redacted before it is returned — credentials in URLs,
        authorization headers, cookies, secret-bearing directives, and the query
        parameters configured for this host. Redaction is best-effort pattern
        matching, and `redacted: true` means scrubbing ran, not that the output
        is certified clean. Private keys are never read at all.

        `nginx -T` is a diagnostic, not a no-op: it parses the whole
        configuration, opening every included file and referenced certificate.
        It does not reload or restart the service.

        Args:
            server_id: A target from `list_servers`.
            vhost_id: A `vhost_id` from `list_virtual_hosts` to return just that
                `server { ... }` block.
            config_file: A file path listed in this dump's `data.files`.
            include_text: Set true to include the selected text. Without a
                selector this stays false — the whole effective config of a busy
                host is far too large for one result.
        """
        parsed, exit_status, notes = discovery.effective_config(server)
        files = [
            {
                "path": path,
                "lines": text.count("\n") + 1,
                "bytes": len(text.encode("utf-8", errors="replace")),
            }
            for path, text in parsed.files.items()
        ]

        data: dict = {"files": files, "file_count": len(files), "text": None, "selection": None}
        redacted = False
        limitations = list(notes)

        if vhost_id or config_file:
            text, selection_notes = nginx_parse.slice_config(
                parsed, vhost_id=vhost_id, file=config_file
            )
            limitations.extend(selection_notes)
            if text:
                # A selector IS the request for text; include_text only matters
                # for the no-selector case, which is refused below.
                scrubbed, redacted = redact_for(server, text)
                data["text"] = scrubbed
                data["selection"] = {"vhost_id": vhost_id, "config_file": config_file}
        elif include_text:
            limitations.append(
                "include_text without a selector is refused: pass vhost_id or config_file. "
                "The full effective configuration of a real host does not fit in one result."
            )

        if parsed.parse_errors:
            limitations.extend(parsed.parse_errors)

        return envelope(
            data,
            server_id=server.id,
            operation="get_nginx_config",
            params={"vhost_id": vhost_id, "config_file": config_file},
            exit_status=exit_status,
            total=len(files),
            redacted=redacted,
            observations=[f"Effective configuration spans {len(files)} file(s)."],
            errors=(
                [err(ErrorCode.PARSING_INCOMPLETE, "; ".join(parsed.parse_errors[:3]), server.id)]
                if parsed.parse_errors
                else []
            ),
            limitations=limitations
            + [
                "Redaction is best-effort pattern matching over configuration text; see "
                "app/core/redact.py for its documented coverage and gaps."
            ],
        )

    # -- test_nginx_config -------------------------------------------------

    @mcp.tool
    @expose("test_nginx_config")
    @guarded("test_nginx_config")
    def test_nginx_config(server: ServerEntry) -> dict:
        """Validate the active NGINX configuration with `nginx -t`.

        Returns the exit code, a pass/fail verdict, and the emitted warnings and
        errors split apart, each with the source file and line reference NGINX
        reported where one is available.

        This never reloads, restarts, or signals NGINX. It is not, however, free
        of side effects, and is not described as such: `nginx -t` parses the
        whole configuration, which opens every included file and referenced
        certificate, and can create paths the configuration names (a log file
        that does not yet exist, for example). It leaves configuration content
        and the running service untouched.

        Args:
            server_id: A target from `list_servers`.
        """
        discovery.require(server, "test_nginx_config", "Configuration validation")
        result = ops.run_op(server, "nginx_test_config")
        text = result.stdout or result.stderr

        warnings, errors_found = [], []
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            entry = {"message": stripped, **_source_reference(stripped)}
            if re.search(r"(?i)\[warn\]|\bwarning\b", stripped):
                warnings.append(entry)
            elif re.search(r"(?i)\[emerg\]|\[error\]|\[crit\]|failed", stripped):
                errors_found.append(entry)

        valid = result.exit_status == 0
        if not valid:
            failure = ops.classify_failure(result, server, "nginx -t")
            # "the account may not read the config" and "the config is invalid"
            # are different answers. nginx reports the first as [emerg] too, so
            # the permission check has to win over the emerg-means-invalid path.
            if failure is not None and failure.code is ErrorCode.ACCESS_DENIED:
                raise failure

        scrubbed, redacted = redact_for(server, {"warnings": warnings, "errors": errors_found})

        return envelope(
            {
                "valid": valid,
                "verdict": "configuration test is successful" if valid else "configuration test failed",
                "warnings": scrubbed["warnings"],
                "errors": scrubbed["errors"],
            },
            server_id=server.id,
            operation="test_nginx_config",
            exit_status=result.exit_status,
            redacted=redacted,
            observations=[
                f"nginx -t exited {result.exit_status}: "
                f"{'valid' if valid else 'invalid'}; "
                f"{len(warnings)} warning(s), {len(errors_found)} error(s)."
            ],
            evidence=[{"operation": "nginx_test_config", "output": redact_for(server, text)[0][:4000]}],
            limitations=[
                "nginx -t validates the configuration NGINX would load now. A valid result "
                "does not mean the running process is using it — a configuration edited "
                "since the last reload tests fine while the old one is still serving. "
                "Compare with the master process start time from get_nginx_status.",
                "nginx -t opens every included file and referenced certificate, and may "
                "create paths the configuration names. It does not reload or restart NGINX.",
            ],
        )

    # -- list_virtual_hosts ------------------------------------------------

    @mcp.tool
    @expose("list_virtual_hosts")
    @guarded("list_virtual_hosts")
    def list_virtual_hosts(
        server: ServerEntry,
        server_name: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict:
        """Extract the virtual hosts and upstreams from the effective configuration.

        For each `server { ... }` block: its `server_name` values, parsed
        `listen` directives (address, port, ssl/http2 flags), every `location`
        with its proxy targets, the public TLS certificate paths, and the source
        file and line of each. `upstream { ... }` blocks are returned alongside,
        with their members and balancing method.

        Proxy targets are classified honestly into one of three outcomes:
        `upstream_block` (the target names a declared upstream, which is
        included), `literal` (a fixed host and port), or `undetermined` — which
        is what a `proxy_pass http://$backend` gets. A destination NGINX decides
        per request is never resolved to a single machine here; the raw
        directive text and the reason are returned instead.

        `includes` need no handling: `nginx -T` has already expanded them.
        Syntax this parser cannot read is reported in `errors` as
        `ParsingIncomplete` rather than silently yielding fewer hosts.

        Args:
            server_id: A target from `list_servers`.
            server_name: Return only hosts whose `server_name` list contains
                this exact value, or matches it as a wildcard entry.
            limit: Maximum hosts to return (default 50).
            offset: Pagination offset.
        """
        parsed, exit_status, notes = discovery.effective_config(server)
        hosts = nginx_parse.extract_virtual_hosts(parsed)
        upstreams = nginx_parse.extract_upstreams(parsed)

        if server_name:
            wanted = server_name.strip().lower()
            hosts = [
                h for h in hosts
                if any(_name_matches(wanted, n) for n in h["server_names"])
            ]

        page, truncated, total = paginate(hosts, limit, offset)
        scrubbed, redacted = redact_for(
            server, {"virtual_hosts": page, "upstreams": upstreams}
        )

        undetermined = sum(
            1
            for host in page
            for location in host["locations"]
            for target in location["proxy_targets"]
            if target.get("resolution") == "undetermined"
        )
        limitations = list(notes)
        if undetermined:
            limitations.append(
                f"{undetermined} proxy target(s) use a runtime variable; their destination is "
                "chosen per request and cannot be established from the configuration alone."
            )
        limitations.append(
            "A certificate path here is what the configuration names. Whether that file is "
            "the certificate actually served depends on SNI and the matched server block — "
            "use inspect_tls_certificate for the file's real content."
        )

        return envelope(
            scrubbed,
            server_id=server.id,
            operation="list_virtual_hosts",
            params={"server_name": server_name, "limit": limit, "offset": offset},
            exit_status=exit_status,
            total=total,
            truncated=truncated,
            redacted=redacted,
            observations=[
                f"{total} virtual host(s) and {len(upstreams)} upstream block(s) in the "
                "effective configuration."
            ],
            errors=(
                [err(ErrorCode.PARSING_INCOMPLETE, "; ".join(parsed.parse_errors[:3]), server.id)]
                if parsed.parse_errors
                else []
            ),
            limitations=limitations,
        )


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _match(pattern: re.Pattern[str], text: str) -> str | None:
    found = pattern.search(text)
    return found.group("value").strip() if found else None


def _name_matches(wanted: str, configured: str) -> bool:
    configured = configured.strip().lower()
    if configured == wanted:
        return True
    if configured.startswith("*.") and wanted.endswith(configured[1:]):
        return True
    return configured.endswith(".*") and wanted.startswith(configured[:-1])


def _source_reference(line: str) -> dict:
    """Pull `in /etc/nginx/nginx.conf:42` out of an nginx diagnostic line."""
    found = re.search(r"in (?P<file>/\S+):(?P<line>\d+)", line)
    if not found:
        return {"source": None}
    return {"source": {"file": found.group("file"), "line": int(found.group("line"))}}


def _service_state(server: ServerEntry, errors: list[dict], limitations: list[str]) -> dict:
    manager = server.nginx.service_manager
    try:
        result = ops.run_op(server, "service_status")
    except NginxMcpError as exc:
        errors.append(exc.to_dict())
        return {"manager": manager, "state": "unknown", "properties": {}}

    text = result.stdout or result.stderr
    if "manager:none" in text:
        limitations.append(
            "This host has neither systemd nor a SysV `service` command; there is no "
            "service-manager view. Judge from the process table and sockets instead."
        )
        return {"manager": "none", "state": "unknown", "properties": {}}
    if "manager:sysv" in text or manager in {"sysv", "openrc"}:
        running = bool(re.search(r"(?i)\bis running\b|\bactive \(running\)", text))
        limitations.append(
            "SysV `service status` output is not machine-readable across distributions; "
            "the state here is inferred from its text."
        )
        return {
            "manager": "sysv",
            "state": "running" if running else "unknown",
            "properties": {},
            "raw": text[:1000],
        }

    properties = {}
    for line in text.splitlines():
        found = _SYSTEMD_PROPERTY.match(line.strip())
        if found:
            properties[found.group("key")] = found.group("value")
    state = properties.get("ActiveState", "unknown")
    if properties.get("LoadState") == "not-found":
        errors.append(
            err(
                ErrorCode.NOT_FOUND,
                f"systemd has no unit named {server.nginx.service_name!r} on {server.id}",
                server.id,
            )
        )
    return {
        "manager": "systemd",
        "state": state,
        "sub_state": properties.get("SubState"),
        "main_pid": properties.get("MainPID"),
        "started_at": properties.get("ExecMainStartTimestamp"),
        "restarts": properties.get("NRestarts"),
        "unit_file": properties.get("FragmentPath"),
        "properties": properties,
    }


def _process_state(server: ServerEntry, errors: list[dict]) -> tuple[list[dict], dict | None]:
    try:
        result = ops.run_op(server, "process_list")
    except NginxMcpError as exc:
        errors.append(exc.to_dict())
        return [], None

    processes = []
    for line in result.stdout.splitlines():
        found = _PS_ROW.match(line)
        if not found:
            continue
        args = found.group("args")
        # `nginx:` is how the master and workers retitle themselves; the plain
        # binary path catches a just-started process before it retitles.
        if "nginx" not in args or "grep" in args:
            continue
        processes.append(
            {
                "pid": int(found.group("pid")),
                "ppid": int(found.group("ppid")),
                "user": found.group("user"),
                "state": found.group("stat"),
                "uptime_seconds": int(found.group("etimes")),
                "rss_kb": int(found.group("rss")),
                "command": args,
                "role": "master" if "master process" in args else
                        "worker" if "worker process" in args else "other",
            }
        )
    master = next((p for p in processes if p["role"] == "master"), None)
    return processes, master


def _socket_state(server: ServerEntry, errors: list[dict]) -> tuple[list[dict], list[str]]:
    try:
        result = ops.run_op(server, "listening_sockets")
    except NginxMcpError as exc:
        errors.append(exc.to_dict())
        return [], []

    sockets: list[dict] = []
    limitations: list[str] = []
    owner_hidden = False
    for line in result.stdout.splitlines():
        stripped = line.strip()
        if not stripped or stripped.lower().startswith(("state", "netid", "active", "proto")):
            continue
        found = _SS_ROW.match(stripped)
        if not found:
            continue
        local = found.group("local")
        address, _, port = local.rpartition(":")
        extra = found.group("extra") or ""
        process = None
        proc_match = re.search(r'users:\(\("(?P<name>[^"]+)",pid=(?P<pid>\d+)', extra)
        if proc_match:
            process = {"name": proc_match.group("name"), "pid": int(proc_match.group("pid"))}
        elif "users:" not in extra:
            owner_hidden = True
        sockets.append(
            {
                "protocol": found.group("netid") or "tcp",
                # `127.0.0.53%lo` — ss appends the interface; keep it, it is real.
                "address": address.strip("[]") or "*",
                "port": int(port) if port.isdigit() else None,
                "state": found.group("state"),
                "process": process,
            }
        )
    if owner_hidden:
        limitations.append(
            "Socket owner (process name/pid) was not visible for some sockets — that "
            "information is root-only on Linux. The sockets themselves are listed."
        )
    return sockets, limitations
