"""Parser for ``nginx -T`` output.

What this parses is the *effective* configuration: nginx has already resolved
every ``include``, so this parser never has to. What it cannot resolve is
anything nginx resolves at request time — variables in a ``proxy_pass``, a map,
a ``$host``-derived upstream, JavaScript or Lua handlers. Those are reported as
``resolution: "undetermined"`` with the literal text, never guessed into a
concrete destination. A troubleshooting agent that is told "this proxies to
backend-a" when the config actually says ``proxy_pass http://$backend`` will
confidently debug the wrong machine.

Unsupported or unparseable syntax is reported in ``parse_errors`` and sets
``ParsingIncomplete`` on the result rather than silently yielding fewer vhosts.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# `nginx -T` prefixes each file with this marker.
_FILE_MARKER = re.compile(r"^#\s*configuration file (?P<path>\S+):\s*$")
# A directive argument containing a runtime variable.
_VARIABLE = re.compile(r"\$[A-Za-z_][A-Za-z0-9_]*|\$\{[A-Za-z_][A-Za-z0-9_]*\}")


@dataclass
class SourceRef:
    file: str
    line: int

    def as_dict(self) -> dict:
        return {"file": self.file, "line": self.line}


@dataclass
class Directive:
    name: str
    args: list[str]
    source: SourceRef
    block: list[Directive] = field(default_factory=list)


@dataclass
class ParsedConfig:
    files: dict[str, str]                      # path -> raw text
    directives: list[Directive]                # top-level
    parse_errors: list[str] = field(default_factory=list)

    @property
    def complete(self) -> bool:
        return not self.parse_errors


# ---------------------------------------------------------------------------
# Splitting `nginx -T` into files
# ---------------------------------------------------------------------------

def split_dump(dump: str) -> tuple[dict[str, str], list[str]]:
    """Split a ``nginx -T`` dump into {path: text}. Returns (files, warnings)."""
    files: dict[str, str] = {}
    warnings: list[str] = []
    current: str | None = None
    buffer: list[str] = []

    for line in dump.splitlines():
        match = _FILE_MARKER.match(line)
        if match:
            if current is not None:
                files[current] = "\n".join(buffer)
            current = match.group("path")
            buffer = []
            continue
        if current is None:
            # Leading noise: the `nginx: the configuration file ... syntax is ok`
            # banner nginx -T prints before the dump.
            continue
        buffer.append(line)
    if current is not None:
        files[current] = "\n".join(buffer)

    if not files:
        warnings.append(
            "No '# configuration file <path>:' markers found — the dump may be truncated "
            "or this nginx build does not emit them."
        )
    return files, warnings


# ---------------------------------------------------------------------------
# Tokenising one file into a directive tree
# ---------------------------------------------------------------------------

def _tokenize(text: str) -> list[tuple[str, int, bool]]:
    """Yield (token, line_number, is_brace). Honours quotes and comments."""
    tokens: list[tuple[str, int, bool]] = []
    line = 1
    i = 0
    length = len(text)
    current = []
    current_line = 1

    def flush():
        nonlocal current
        if current:
            tokens.append(("".join(current), current_line, False))
            current = []

    while i < length:
        ch = text[i]
        if ch == "\n":
            flush()
            line += 1
            i += 1
            continue
        if ch == "#" and not current:
            while i < length and text[i] != "\n":
                i += 1
            continue
        if ch in " \t\r":
            flush()
            i += 1
            continue
        if ch in "{};":
            flush()
            tokens.append((ch, line, True))
            i += 1
            continue
        if ch in "\"'":
            quote = ch
            i += 1
            if not current:
                current_line = line
            while i < length and text[i] != quote:
                if text[i] == "\\" and i + 1 < length:
                    current.append(text[i + 1])
                    i += 2
                    continue
                if text[i] == "\n":
                    line += 1
                current.append(text[i])
                i += 1
            i += 1  # closing quote
            continue
        if not current:
            current_line = line
        current.append(ch)
        i += 1
    flush()
    return tokens


def parse_file(path: str, text: str) -> tuple[list[Directive], list[str]]:
    """Parse one configuration file into a directive tree."""
    tokens = _tokenize(text)
    errors: list[str] = []
    root: list[Directive] = []
    stack: list[list[Directive]] = [root]
    pending: list[str] = []
    pending_line = 1

    for token, line, is_brace in tokens:
        if not is_brace:
            if not pending:
                pending_line = line
            pending.append(token)
            continue
        if token == ";":
            if pending:
                stack[-1].append(
                    Directive(pending[0], pending[1:], SourceRef(path, pending_line))
                )
                pending = []
            continue
        if token == "{":
            if not pending:
                errors.append(f"{path}:{line}: '{{' with no preceding directive")
                continue
            directive = Directive(pending[0], pending[1:], SourceRef(path, pending_line))
            stack[-1].append(directive)
            stack.append(directive.block)
            pending = []
            continue
        if token == "}":
            if len(stack) == 1:
                errors.append(f"{path}:{line}: unmatched '}}'")
                continue
            stack.pop()

    if len(stack) != 1:
        errors.append(f"{path}: {len(stack) - 1} unclosed block(s) — output may be truncated")
    if pending:
        errors.append(f"{path}:{pending_line}: directive {pending[0]!r} without a terminating ';'")
    return root, errors


def parse_dump(dump: str) -> ParsedConfig:
    files, warnings = split_dump(dump)
    directives: list[Directive] = []
    errors = list(warnings)
    for path, text in files.items():
        parsed, file_errors = parse_file(path, text)
        directives.extend(parsed)
        errors.extend(file_errors)
    return ParsedConfig(files=files, directives=directives, parse_errors=errors)


# ---------------------------------------------------------------------------
# Extraction
# ---------------------------------------------------------------------------

def _walk(directives: list[Directive], name: str, _path=()):
    for directive in directives:
        if directive.name == name:
            yield directive, _path
        if directive.block:
            yield from _walk(directive.block, name, (*_path, directive))


def _has_variable(value: str) -> bool:
    return bool(_VARIABLE.search(value))


def _collect(block: list[Directive], name: str) -> list[Directive]:
    return [d for d in block if d.name == name]


def extract_upstreams(config: ParsedConfig) -> list[dict]:
    """``upstream <name> { server ...; }`` blocks."""
    upstreams = []
    for directive, _ in _walk(config.directives, "upstream"):
        if not directive.args:
            continue
        servers = []
        for entry in _collect(directive.block, "server"):
            if not entry.args:
                continue
            servers.append(
                {
                    "address": entry.args[0],
                    "parameters": entry.args[1:],
                    "down": "down" in entry.args[1:],
                    "backup": "backup" in entry.args[1:],
                    "source": entry.source.as_dict(),
                }
            )
        balancing = next(
            (d.name for d in directive.block
             if d.name in {"least_conn", "ip_hash", "random", "hash"}),
            "round_robin",
        )
        upstreams.append(
            {
                "name": directive.args[0],
                "servers": servers,
                "balancing": balancing,
                "keepalive": next(
                    (d.args[0] for d in _collect(directive.block, "keepalive") if d.args), None
                ),
                "source": directive.source.as_dict(),
            }
        )
    return upstreams


def _proxy_target(args: list[str], upstream_names: set[str]) -> dict:
    """Describe a proxy_pass target without over-claiming.

    Three honest outcomes: it names a declared upstream block, it is a literal
    URL, or it contains a variable and the destination is decided per request.
    """
    raw = args[0] if args else ""
    if _has_variable(raw):
        return {
            "raw": raw,
            "resolution": "undetermined",
            "reason": "contains a runtime variable; the destination is chosen per request",
        }
    match = re.match(r"\A(?P<scheme>https?|grpcs?)://(?P<host>[^/:]+)(:(?P<port>\d+))?(?P<path>/.*)?\Z", raw)
    if not match:
        return {"raw": raw, "resolution": "undetermined", "reason": "unrecognised proxy_pass form"}
    host = match.group("host")
    if host in upstream_names:
        return {
            "raw": raw,
            "resolution": "upstream_block",
            "upstream": host,
            "scheme": match.group("scheme"),
            "path": match.group("path"),
        }
    return {
        "raw": raw,
        "resolution": "literal",
        "host": host,
        "port": int(match.group("port")) if match.group("port") else None,
        "scheme": match.group("scheme"),
        "path": match.group("path"),
    }


def _parse_listen(args: list[str]) -> dict:
    """``listen`` is positional and overloaded; report what is certain."""
    if not args:
        return {"raw": "", "ssl": False}
    spec = args[0]
    flags = args[1:]
    host = port = None
    if spec.startswith("["):  # [::]:443
        host, _, rest = spec.partition("]")
        host = host.lstrip("[")
        port = rest.lstrip(":") or None
    elif ":" in spec:
        host, _, port = spec.rpartition(":")
    elif spec.isdigit():
        port = spec
    elif spec.startswith("unix:"):
        host, port = spec, None
    else:
        host = spec
    return {
        "raw": " ".join(args),
        "address": host or None,
        "port": int(port) if port and str(port).isdigit() else None,
        "ssl": "ssl" in flags or "quic" in flags,
        "http2": "http2" in flags,
        "default_server": "default_server" in flags,
    }


def extract_virtual_hosts(config: ParsedConfig) -> list[dict]:
    """``server { ... }`` blocks with their listens, names, locations and TLS."""
    upstream_names = {u["name"] for u in extract_upstreams(config)}
    hosts = []
    for index, (directive, parents) in enumerate(_walk(config.directives, "server")):
        # `server` inside `upstream` is an upstream member, not a virtual host.
        if parents and parents[-1].name == "upstream":
            continue
        block = directive.block
        server_names: list[str] = []
        for entry in _collect(block, "server_name"):
            server_names.extend(entry.args)

        listens = [_parse_listen(d.args) for d in _collect(block, "listen")]
        certificates = [
            {"path": d.args[0], "source": d.source.as_dict()}
            for d in _collect(block, "ssl_certificate")
            if d.args
        ]
        # The private key is reported as a configured path and nothing more; no
        # operation in this server will read it.
        private_keys = [
            {"path": d.args[0], "source": d.source.as_dict(), "read": False}
            for d in _collect(block, "ssl_certificate_key")
            if d.args
        ]

        locations = []
        for location in _collect(block, "location"):
            proxies = _collect(location.block, "proxy_pass") + _collect(location.block, "grpc_pass")
            locations.append(
                {
                    "match": " ".join(location.args),
                    "proxy_targets": [
                        {**_proxy_target(p.args, upstream_names), "source": p.source.as_dict()}
                        for p in proxies
                    ],
                    "root": next((d.args[0] for d in _collect(location.block, "root") if d.args), None),
                    "alias": next((d.args[0] for d in _collect(location.block, "alias") if d.args), None),
                    "returns": [" ".join(d.args) for d in _collect(location.block, "return")],
                    "source": location.source.as_dict(),
                }
            )

        hosts.append(
            {
                # Stable within one dump; used by get_nginx_config to select a
                # block without ever accepting a filesystem path.
                "vhost_id": f"vhost-{index}",
                "server_names": server_names or ["(none — matches by listen only)"],
                "listen": listens,
                "locations": locations,
                "tls_certificates": certificates,
                "tls_key_references": private_keys,
                "source": directive.source.as_dict(),
            }
        )
    return hosts


def certificate_paths(config: ParsedConfig) -> list[dict]:
    """Every configured ``ssl_certificate`` (public chain only), deduplicated."""
    seen: dict[str, dict] = {}
    for directive, _ in _walk(config.directives, "ssl_certificate"):
        if not directive.args:
            continue
        path = directive.args[0]
        if _has_variable(path):
            continue
        seen.setdefault(
            path,
            {
                "cert_id": f"cert-{len(seen)}",
                "path": path,
                "source": directive.source.as_dict(),
            },
        )
    return list(seen.values())


def slice_config(config: ParsedConfig, *, vhost_id: str | None, file: str | None) -> tuple[str, list[str]]:
    """Return a bounded slice of the dump plus notes.

    Selection is by discovered identifier (``vhost_id``) or by a file path that
    appeared in the dump — never by a path the client invents.
    """
    notes: list[str] = []
    if vhost_id:
        for host in extract_virtual_hosts(config):
            if host["vhost_id"] == vhost_id:
                path = host["source"]["file"]
                text = config.files.get(path, "")
                start = host["source"]["line"]
                lines = text.splitlines()
                # From the server{ line to the end of its block, by brace depth.
                depth = 0
                chunk = []
                for raw in lines[start - 1 :]:
                    chunk.append(raw)
                    depth += raw.count("{") - raw.count("}")
                    if depth <= 0 and len(chunk) > 1:
                        break
                notes.append(f"Slice of {path} starting at line {start}")
                return "\n".join(chunk), notes
        notes.append(f"vhost_id {vhost_id!r} not found in this dump")
        return "", notes
    if file:
        if file not in config.files:
            notes.append(
                f"{file!r} is not one of the files in this dump "
                f"({len(config.files)} files; call with no selector to list them)"
            )
            return "", notes
        return config.files[file], [f"Full contents of {file}"]
    return "", ["No selector given"]
