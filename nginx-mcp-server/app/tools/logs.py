"""Bounded log retrieval and error summarisation."""

from __future__ import annotations

from app.core.envelope import envelope, err, paginate
from app.core.errors import ErrorCode, NginxMcpError
from app.inventory import ServerEntry
from app.services import discovery, logparse, ops
from app.tools.base import guarded, redact_for
from app.tools.registry import expose


def register_log_tools(mcp) -> None:
    @mcp.tool
    @expose("get_recent_logs")
    @guarded("get_recent_logs")
    def get_recent_logs(
        server: ServerEntry,
        log_id: str,
        max_lines: int = 200,
        max_bytes: int | None = None,
        contains: str | None = None,
        status: int | None = None,
        status_class: str | None = None,
        level: str | None = None,
        since: str | None = None,
        until: str | None = None,
        limit: int = 200,
        offset: int = 0,
    ) -> dict:
        """Read a bounded sample from one approved log source.

        `log_id` must be a source listed for this host by `list_servers` — an
        access log, an error log, or a systemd journal unit. Arbitrary file
        paths are not accepted.

        The bound is applied at the source, not afterwards: the read is the last
        `max_bytes` bytes and then the last `max_lines` lines of that window, so
        a multi-gigabyte access log is never transferred. `data.sample` reports
        what was actually read, including `window_hit` — true when the ceiling
        was reached, meaning older matching lines exist above the window.

        Filters run on the collected sample, in this process. `contains` is a
        literal substring, never a regex and never a search expression sent to
        the host. The consequence is stated rather than hidden: a filter cannot
        reach lines outside the window that was read.

        Lines are parsed per this source's configured format (`combined` by
        default, or `common`, `json`, or a literal `log_format` body from the
        inventory) and redacted before return.

        Args:
            server_id: A target from `list_servers`.
            log_id: An approved log source id for this host.
            max_lines: Lines to keep from the tail (host-side bound).
            max_bytes: Bytes to read from the tail (host-side bound).
            contains: Literal substring filter, applied to the sample.
            status: Exact HTTP status filter (access logs).
            status_class: `4xx` / `5xx` style class filter (access logs).
            level: Severity filter such as `error`, `warn`, `crit` (error logs).
            since: ISO timestamp lower bound, applied within the window.
            until: ISO timestamp upper bound, applied within the window.
            limit: Records to return after filtering.
            offset: Pagination offset.
        """
        source = server.log_source(log_id)
        records, sample, exit_status = _collect(server, source, max_lines, max_bytes)

        filtered, filter_notes = logparse.filter_records(
            records, contains=contains, status=status, status_class=status_class,
            level=level, since=since, until=until,
        )
        page, truncated, total = paginate(filtered, limit, offset)
        scrubbed, redacted = redact_for(server, page)

        return envelope(
            {"entries": scrubbed, "sample": sample.as_dict(), "log": {
                "id": source.id, "kind": source.kind, "format": source.format}},
            server_id=server.id,
            operation="get_recent_logs",
            params={"log_id": log_id, "max_lines": max_lines, "contains": bool(contains),
                    "status": status, "status_class": status_class, "level": level},
            exit_status=exit_status,
            total=total,
            truncated=truncated,
            redacted=redacted,
            observations=[
                f"Read {sample.lines_read} line(s) from {source.id}; "
                f"{total} matched the filters."
            ],
            errors=(
                [err(ErrorCode.PARSING_INCOMPLETE,
                     f"{sample.parse_failures} line(s) did not match the configured "
                     f"format {source.format!r} and are returned raw", server.id)]
                if sample.parse_failures
                else []
            ),
            limitations=filter_notes + _sample_limitations(sample),
        )

    @mcp.tool
    @expose("summarize_errors")
    @guarded("summarize_errors")
    def summarize_errors(
        server: ServerEntry,
        access_log_id: str | None = None,
        error_log_id: str | None = None,
        max_lines: int = 1000,
        max_bytes: int | None = None,
    ) -> dict:
        """Summarise failures in a bounded sample of this host's logs.

        Aggregates an access-log sample into status classes, the most frequent
        statuses, and the routes failing most often; and an error-log sample
        into classified families — upstream timeouts, connection refusals,
        unreachable upstreams, `no live upstreams`, DNS resolution failures, TLS
        handshake and certificate errors, permission and open-file failures,
        worker limits.

        Every number here describes **the lines that were read**, not the
        period. `data.sample` carries the line and byte counts, the parse
        failures, the observed timestamp span, and `window_hit`. When
        `window_hit` is true, older matching entries exist above the window and
        these counts are a lower bound — do not report them as a total for an
        hour or a day.

        Both sources default to this host's first approved access and error log.
        Log formats come from the inventory; `combined` is a default, not an
        assumption.

        Args:
            server_id: A target from `list_servers`.
            access_log_id: Approved access-log source; defaults to the first one.
            error_log_id: Approved error-log source; defaults to the first one.
            max_lines: Lines to sample from each source (host-side bound).
            max_bytes: Bytes to read from each tail (host-side bound).
        """
        errors: list[dict] = []
        access_records: list[dict] = []
        error_records: list[dict] = []
        combined = logparse.Sample()

        access_source = _pick(server, access_log_id, "access")
        error_source = _pick(server, error_log_id, "error")
        if access_source is None and error_source is None:
            raise NginxMcpError(
                ErrorCode.UNSUPPORTED,
                f"No approved access or error log source is configured for {server.id}.",
                server.id,
            )

        for source, bucket in ((access_source, "access"), (error_source, "error")):
            if source is None:
                errors.append(
                    err(ErrorCode.NOT_FOUND, f"No approved {bucket} log source on {server.id}",
                        server.id)
                )
                continue
            try:
                records, sample, _ = _collect(server, source, max_lines, max_bytes)
            except NginxMcpError as exc:
                # A partial summary beats no summary: an unreadable access log
                # must not hide what the error log says.
                errors.append(exc.to_dict())
                continue
            if bucket == "access":
                access_records = records
            else:
                error_records = records
            combined.lines_read += sample.lines_read
            combined.bytes_read += sample.bytes_read
            combined.parse_failures += sample.parse_failures
            combined.window_hit = combined.window_hit or sample.window_hit
            combined.notes.extend(f"{source.id}: {n}" for n in sample.notes)
            for attribute, chooser in (("earliest", min), ("latest", max)):
                value = getattr(sample, attribute)
                if value:
                    current = getattr(combined, attribute)
                    setattr(combined, attribute, chooser(current, value) if current else value)

        summary = logparse.summarize(access_records, error_records, combined)
        scrubbed, redacted = redact_for(server, summary)

        observations = [
            f"{summary['access']['status_classes']['5xx']} 5xx and "
            f"{summary['access']['status_classes']['4xx']} 4xx response(s) in the access sample.",
            f"{summary['errors']['upstream_timeouts']} upstream timeout(s), "
            f"{summary['errors']['connection_failures']} connection failure(s), "
            f"{summary['errors']['tls_errors']} TLS error(s) in the error sample.",
        ]

        return envelope(
            scrubbed,
            server_id=server.id,
            operation="summarize_errors",
            params={
                "access_log_id": access_source.id if access_source else None,
                "error_log_id": error_source.id if error_source else None,
                "max_lines": max_lines,
            },
            redacted=redacted,
            observations=observations,
            errors=errors,
            limitations=_sample_limitations(combined)
            + [
                "These counts describe the sampled lines only. They are not a count for a "
                "time period, and they are a lower bound whenever sample.window_hit is true.",
                "A classification names the message family NGINX logged. It is an "
                "observation, not a diagnosis: 'connect() failed (111: Connection refused)' "
                "says the upstream refused a connection, not why it was down.",
            ],
        )


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _pick(server: ServerEntry, log_id: str | None, kind: str):
    if log_id:
        source = server.log_source(log_id)
        if source.kind != kind and not (kind == "error" and source.kind == "journal"):
            raise NginxMcpError(
                ErrorCode.INVALID_INPUT,
                f"Log source {log_id!r} is of kind {source.kind!r}, not {kind!r}",
                server.id,
            )
        return source
    for source in server.logs:
        if source.kind == kind:
            return source
    if kind == "error":
        return next((s for s in server.logs if s.kind == "journal"), None)
    return None


def _collect(server: ServerEntry, source, max_lines: int, max_bytes: int | None):
    """Run the bounded read and parse it per the source's kind and format."""
    if source.kind == "journal":
        discovery.require(server, "get_recent_logs_journal", f"Reading journal unit {source.unit!r}")
        result = ops.run_op(server, "journal", log_id=source.id, max_lines=max_lines)
    else:
        discovery.require(server, "get_recent_logs_file", f"Reading log {source.id!r}")
        result = ops.run_op(
            server, "tail_log", log_id=source.id, max_lines=max_lines, max_bytes=max_bytes
        )

    failure = ops.classify_failure(result, server, f"reading log {source.id!r}")
    if failure is not None and not result.stdout.strip():
        raise failure

    lines = result.stdout.splitlines()
    if source.kind == "access":
        records, sample = logparse.parse_access_lines(lines, source.format)
    else:
        records, sample = logparse.parse_error_lines(lines)

    sample.bytes_read = len(result.stdout.encode("utf-8", errors="replace"))
    sample.window_hit = result.truncated or len(lines) >= max_lines
    if failure is not None:
        sample.notes.append(f"the read exited {result.exit_status}: {failure.code.value}")
    return records, sample, result.exit_status


def _sample_limitations(sample: logparse.Sample) -> list[str]:
    notes = list(sample.notes)
    if sample.window_hit:
        notes.append(
            "The read hit its byte/line ceiling: older entries exist above this window. "
            "Counts are a lower bound for any period wider than "
            f"{sample.earliest or 'the sample start'} to {sample.latest or 'its end'}."
        )
    if sample.parse_failures:
        notes.append(
            f"{sample.parse_failures} line(s) did not match the configured log format. "
            "If this is most of them, the inventory's format for this source is wrong."
        )
    if not sample.earliest:
        notes.append(
            "No timestamps could be parsed from the sample, so its time coverage is unknown."
        )
    return notes
