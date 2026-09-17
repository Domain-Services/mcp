"""Access- and error-log parsing over a bounded sample.

Two things this module is careful about:

**The sample is not the period.** Every count here describes the lines that were
actually read — the last N bytes and M lines of the file. It is not a count for
"the last hour" even when every line in the sample falls in the last hour, because
older matching lines may sit just above the byte window. Results therefore carry
``sample`` metadata (lines read, bytes read, whether the window was hit, and the
timestamp span observed) and the caller surfaces it. Reporting "12 502s in the
last hour" from a truncated tail is the single easiest way to send someone
debugging the wrong incident.

**The log format is configurable.** ``combined`` is the default but not an
assumption: an inventory entry may give ``common``, ``json``, or a literal nginx
``log_format`` body, which is compiled into a regex here.
"""

from __future__ import annotations

import contextlib
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime

# nginx's own predefined formats.
_BUILTIN_FORMATS = {
    "combined": '$remote_addr - $remote_user [$time_local] "$request" $status '
                '$body_bytes_sent "$http_referer" "$http_user_agent"',
    "common": '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent',
}

_VAR = re.compile(r"\$([A-Za-z0-9_]+)")

_ERROR_LINE = re.compile(
    r"\A(?P<ts>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) \[(?P<level>\w+)\] "
    r"(?P<pid>\d+)#(?P<tid>\d+): (?:\*(?P<cid>\d+) )?(?P<message>.*)\Z"
)
_ERROR_FIELDS = re.compile(r'(?P<key>client|server|request|upstream|host|referrer): "?(?P<value>[^,"]*)"?')

# nginx renders the errno string via strerror(), and on some builds and libc
# combinations that yields "(111: Unknown error)" rather than
# "(111: Connection refused)" — observed on Ubuntu 22.04 in the integration lab.
# Classifying on the human-readable text alone therefore silently mislabels the
# single most common upstream failure there is. The NUMBER is stable, so it is
# matched first and the text is the fallback.
_ERRNO_CLASSES: tuple[tuple[str, int], ...] = (
    ("upstream_timeout", 110),               # ETIMEDOUT
    ("upstream_connection_refused", 111),    # ECONNREFUSED
    ("upstream_unreachable", 113),           # EHOSTUNREACH
    ("upstream_unreachable", 101),           # ENETUNREACH
    ("upstream_reset", 104),                 # ECONNRESET
    ("permission", 13),                      # EACCES
    ("open_file", 2),                        # ENOENT
    ("worker_limits", 24),                   # EMFILE
    ("worker_limits", 23),                   # ENFILE
)
_ERRNO_IN_MESSAGE = re.compile(r"\((?P<errno>\d{1,3}):\s")

# Error-log message families an agent actually acts on differently.
_ERROR_CLASSES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("upstream_timeout", re.compile(r"(?i)upstream timed out|timed out .*while (reading|connecting)")),
    ("upstream_connection_refused", re.compile(r"(?i)connect\(\) failed .*connection refused")),
    ("upstream_unreachable", re.compile(r"(?i)connect\(\) failed .*(no route to host|network is unreachable|host is unreachable)")),
    ("upstream_no_live", re.compile(r"(?i)no live upstreams")),
    ("upstream_invalid_response", re.compile(r"(?i)upstream (sent|prematurely closed)")),
    ("dns_resolution", re.compile(r"(?i)(could not be resolved|name or service not known|temporary failure in name resolution)")),
    ("tls_handshake", re.compile(r"(?i)ssl_do_handshake|ssl handshake|sslv3 alert|tlsv1 alert|no shared cipher")),
    ("tls_certificate", re.compile(r"(?i)certificate verify failed|unable to get local issuer|cannot load certificate|certificate has expired")),
    ("permission", re.compile(r"(?i)permission denied|operation not permitted")),
    ("open_file", re.compile(r"(?i)open\(\) .* failed|no such file or directory")),
    ("worker_limits", re.compile(r"(?i)worker_connections are not enough|too many open files")),
    ("client_closed", re.compile(r"(?i)client (prematurely )?closed connection")),
)


@dataclass
class Sample:
    """What was actually read, so nobody mistakes it for the whole period."""

    lines_read: int = 0
    bytes_read: int = 0
    window_hit: bool = False        # the byte/line ceiling was reached
    parse_failures: int = 0
    earliest: str | None = None
    latest: str | None = None
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "lines_read": self.lines_read,
            "bytes_read": self.bytes_read,
            "window_hit": self.window_hit,
            "parse_failures": self.parse_failures,
            "time_coverage": {"earliest": self.earliest, "latest": self.latest},
            "notes": self.notes,
        }


def compile_access_format(spec: str) -> tuple[re.Pattern[str] | None, list[str], str]:
    """Compile an nginx ``log_format`` body into a regex.

    Returns (pattern, field_names, kind). ``kind`` is 'json' for JSON logs, for
    which there is no regex.
    """
    spec = (spec or "combined").strip()
    if spec.lower() == "json":
        return None, [], "json"
    body = _BUILTIN_FORMATS.get(spec.lower(), spec)

    fields: list[str] = []
    pattern_parts: list[str] = []
    position = 0
    for match in _VAR.finditer(body):
        pattern_parts.append(re.escape(body[position : match.start()]))
        name = match.group(1)
        fields.append(name)
        # A quoted or bracketed field may contain spaces; a bare one may not.
        before = body[match.start() - 1 : match.start()]
        if before == '"':
            pattern_parts.append(rf"(?P<{name}>[^\"]*)")
        elif before == "[":
            pattern_parts.append(rf"(?P<{name}>[^\]]*)")
        else:
            pattern_parts.append(rf"(?P<{name}>\S*)")
        position = match.end()
    pattern_parts.append(re.escape(body[position:]))
    # Anchored to the end of the line. Without this, a format shorter than the
    # real one matches its prefix and every line counts as parsed — a wrong
    # log_format in the inventory would then look like a perfect parse and
    # silently drop the fields it never read.
    pattern_parts.append(r"\s*\Z")

    try:
        return re.compile("".join(pattern_parts)), fields, "regex"
    except re.error:
        return None, fields, "invalid"


def _parse_time_local(value: str) -> str | None:
    """`10/Oct/2024:13:55:36 +0000` -> ISO 8601."""
    try:
        return datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z").isoformat()
    except (ValueError, TypeError):
        return None


def parse_access_lines(lines: list[str], log_format: str) -> tuple[list[dict], Sample]:
    pattern, _fields, kind = compile_access_format(log_format)
    sample = Sample(lines_read=len(lines))
    if kind == "invalid":
        sample.notes.append(
            f"log_format {log_format!r} could not be compiled; lines are returned raw"
        )
        return [{"raw": line} for line in lines], sample

    parsed: list[dict] = []
    timestamps: list[str] = []
    for line in lines:
        if not line.strip():
            continue
        record: dict | None = None
        if kind == "json":
            try:
                loaded = json.loads(line)
                record = loaded if isinstance(loaded, dict) else None
            except ValueError:
                record = None
        else:
            assert pattern is not None
            match = pattern.match(line)
            record = match.groupdict() if match else None

        if record is None:
            sample.parse_failures += 1
            parsed.append({"raw": line, "parsed": False})
            continue

        if "time_local" in record:
            iso = _parse_time_local(record["time_local"])
            if iso:
                record["timestamp"] = iso
                timestamps.append(iso)
        elif "time_iso8601" in record:
            record["timestamp"] = record["time_iso8601"]
            timestamps.append(record["time_iso8601"])

        if "request" in record and isinstance(record["request"], str):
            parts = record["request"].split(" ")
            if len(parts) >= 2:
                record["method"], record["path"] = parts[0], parts[1]
        if "status" in record:
            # A non-numeric status means the format did not line up; keep the
            # raw value rather than dropping the record.
            with contextlib.suppress(TypeError, ValueError):
                record["status"] = int(record["status"])
        record["parsed"] = True
        parsed.append(record)

    if timestamps:
        sample.earliest, sample.latest = min(timestamps), max(timestamps)
    return parsed, sample


def parse_error_lines(lines: list[str]) -> tuple[list[dict], Sample]:
    sample = Sample(lines_read=len(lines))
    parsed: list[dict] = []
    timestamps: list[str] = []
    for line in lines:
        if not line.strip():
            continue
        match = _ERROR_LINE.match(line)
        if not match:
            sample.parse_failures += 1
            parsed.append({"raw": line, "parsed": False})
            continue
        record = match.groupdict()
        iso = record["ts"].replace("/", "-", 2).replace(" ", "T")
        record["timestamp"] = iso
        timestamps.append(iso)
        message = record.get("message") or ""
        record["fields"] = {m.group("key"): m.group("value") for m in _ERROR_FIELDS.finditer(message)}
        record["error_class"] = classify_error(message)
        record["parsed"] = True
        parsed.append(record)
    if timestamps:
        sample.earliest, sample.latest = min(timestamps), max(timestamps)
    return parsed, sample


def classify_error(message: str) -> str:
    """Name the failure family for one error-log message.

    The errno number wins over the message text: nginx's rendering of the errno
    string is not portable (see _ERRNO_CLASSES), while the number is.
    """
    errno_match = _ERRNO_IN_MESSAGE.search(message)
    if errno_match:
        code = int(errno_match.group("errno"))
        # Only meaningful when the message is about reaching an upstream; an
        # errno in some other context still narrows it usefully.
        for name, number in _ERRNO_CLASSES:
            if number == code:
                if name.startswith("upstream_") and "upstream" not in message.lower():
                    break
                return name
    for name, pattern in _ERROR_CLASSES:
        if pattern.search(message):
            return name
    return "other"


def filter_records(
    records: list[dict],
    *,
    contains: str | None = None,
    status: int | None = None,
    status_class: str | None = None,
    level: str | None = None,
    since: str | None = None,
    until: str | None = None,
) -> tuple[list[dict], list[str]]:
    """Apply filters to an already-collected sample.

    Filters run here, in this process, *after* the bounded read. They are never
    sent to the host as a search expression — that keeps a client-supplied string
    from reaching a command line at all, and the byte/line ceiling is what bounds
    the read either way. The cost is honest and stated: a filter cannot reach
    lines outside the collected window.
    """
    notes: list[str] = []
    out = records
    if contains:
        needle = contains.lower()
        # Literal substring, not a regex: a client-supplied regex is a CPU
        # denial-of-service on a large sample.
        out = [r for r in out if needle in json.dumps(r, default=str).lower()]
        notes.append(f"literal filter {contains!r} applied to the collected sample only")
    if status is not None:
        out = [r for r in out if r.get("status") == status]
    if status_class:
        digit = status_class[0]
        out = [r for r in out if str(r.get("status", "")).startswith(digit)]
    if level:
        out = [r for r in out if str(r.get("level", "")).lower() == level.lower()]
    if since:
        out = [r for r in out if (r.get("timestamp") or "") >= since]
        notes.append("time filter applied within the collected window, not the whole file")
    if until:
        out = [r for r in out if (r.get("timestamp") or "") <= until]
    return out, notes


def summarize(access: list[dict], errors: list[dict], sample: Sample) -> dict:
    """Aggregate a bounded sample into the shapes a 502 investigation needs."""
    status_counter: Counter = Counter()
    route_failures: Counter = Counter()
    upstream_status: Counter = Counter()
    methods: Counter = Counter()

    for record in access:
        status = record.get("status")
        if isinstance(status, int):
            status_counter[status] += 1
            if status >= 400:
                route_failures[(record.get("method"), record.get("path"), status)] += 1
        if record.get("method"):
            methods[record["method"]] += 1
        upstream = record.get("upstream_status")
        if upstream:
            upstream_status[str(upstream)] += 1

    error_classes: Counter = Counter()
    error_upstreams: Counter = Counter()
    error_levels: Counter = Counter()
    for record in errors:
        if not record.get("parsed"):
            continue
        error_classes[record.get("error_class", "other")] += 1
        error_levels[str(record.get("level", "")).lower()] += 1
        upstream = (record.get("fields") or {}).get("upstream")
        if upstream:
            error_upstreams[upstream] += 1

    by_class = {
        "4xx": sum(c for s, c in status_counter.items() if 400 <= s < 500),
        "5xx": sum(c for s, c in status_counter.items() if 500 <= s < 600),
        "2xx": sum(c for s, c in status_counter.items() if 200 <= s < 300),
        "3xx": sum(c for s, c in status_counter.items() if 300 <= s < 400),
    }

    return {
        "sample": sample.as_dict(),
        "access": {
            "status_classes": by_class,
            "top_statuses": [
                {"status": s, "count": c} for s, c in status_counter.most_common(10)
            ],
            "top_failing_routes": [
                {"method": m, "path": p, "status": s, "count": c}
                for (m, p, s), c in route_failures.most_common(10)
            ],
            "methods": dict(methods),
            "upstream_status": dict(upstream_status) or None,
        },
        "errors": {
            "by_class": dict(error_classes),
            "by_level": dict(error_levels),
            "upstream_timeouts": error_classes.get("upstream_timeout", 0),
            "connection_failures": (
                error_classes.get("upstream_connection_refused", 0)
                + error_classes.get("upstream_unreachable", 0)
                + error_classes.get("upstream_no_live", 0)
            ),
            "tls_errors": (
                error_classes.get("tls_handshake", 0) + error_classes.get("tls_certificate", 0)
            ),
            "top_upstreams": [
                {"upstream": u, "count": c} for u, c in error_upstreams.most_common(10)
            ],
        },
    }
