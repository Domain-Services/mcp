"""PSRP execution layer: whitelisted, parameterized cmdlet invocation.

All live-domain access goes through this module. Commands are built from a
whitelisted cmdlet name plus a parameter dict passed at the PSRP protocol
level — user input is never concatenated into PowerShell source text.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeoutError
from datetime import datetime, timezone

from app import config
from app.remoting.errors import ErrorCode, RemotingError, classify_ps_error

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Cmdlet whitelist — namespace modules extend this at import time
# ---------------------------------------------------------------------------

_ALLOWED_CMDLETS: set[str] = {
    "Get-ADDomainController",
    "ConvertTo-Json",
}

# Fixed internal script bodies (with param() blocks) registered by namespace
# modules. Script text is code owned by this repo; parameters still travel
# protocol-level, never interpolated.
_SCRIPTS: dict[str, str] = {}


def allow_cmdlets(cmdlets: set[str]) -> None:
    _ALLOWED_CMDLETS.update(cmdlets)


def register_script(name: str, body: str) -> None:
    _SCRIPTS[name] = body


def _check_whitelisted(cmdlet: str) -> None:
    if cmdlet not in _ALLOWED_CMDLETS:
        raise RemotingError(
            ErrorCode.UNSUPPORTED, f"Cmdlet not whitelisted: {cmdlet}"
        )


# ---------------------------------------------------------------------------
# Return envelope
# ---------------------------------------------------------------------------

def envelope(
    data,
    target_server: str | list[str] | None,
    truncated: bool = False,
    errors: list[dict] | None = None,
    total: int | None = None,
    dc_list_age_s: float | None = None,
) -> dict:
    """Common structured return envelope for every remoting-backed tool.

    ``total`` is the count BEFORE pagination. Without it a caller counting
    ``len(data)`` silently reports the page size as the population size — asking
    "how many users are in the domain" returned a different number every time,
    because the page cap (MCP_MAX_RESULTS) and the caller's own ``limit``
    decided the answer.
    """
    out = {
        "data": data,
        "target_server": target_server,
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "truncated": truncated,
        "errors": errors or [],
    }
    if total is not None:
        out["total"] = total
    if dc_list_age_s is not None:
        # Say so when the DC list came from cache. An operator asking "which DCs
        # exist" must not be handed a stale answer that looks live.
        out["dcListAgeSeconds"] = dc_list_age_s
    return out


def paginate(items: list, limit: int | None = None, offset: int = 0) -> tuple[list, bool]:
    """Apply offset/limit; return (page, truncated)."""
    limit = limit or config.settings.max_results
    limit = max(1, min(limit, config.settings.max_results))
    offset = max(0, offset)
    page = items[offset : offset + limit]
    return page, offset + limit < len(items)


# ---------------------------------------------------------------------------
# PSRP invocation
# ---------------------------------------------------------------------------

def _validate_target(server: str) -> None:
    """Kerberos needs an FQDN and mutually authenticates the server; an IP or a
    bare hostname forces (or invites) NTLM, which cannot verify server identity.

    Unless AD_PSRP_ALLOW_NTLM is set, reject IP-address targets and bare short
    hostnames when the configured auth is Kerberos/negotiate. See the transport
    hardening research: target DCs by FQDN over Kerberos.
    """
    s = config.settings
    if s.psrp_allow_ntlm or s.psrp_auth in {"ntlm", "basic", "credssp", "certificate"}:
        return
    host = (server or "").strip()
    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    if is_ip:
        raise RemotingError(
            ErrorCode.UNSUPPORTED,
            f"Refusing to target {host!r} by IP: Kerberos cannot verify server identity for an "
            "IP address. Use the FQDN, or set AD_PSRP_ALLOW_NTLM=true to override.",
            host,
        )
    if "." not in host:
        raise RemotingError(
            ErrorCode.UNSUPPORTED,
            f"Refusing to target bare hostname {host!r}: use a fully-qualified domain name so "
            "Kerberos can mutually authenticate the server, or set AD_PSRP_ALLOW_NTLM=true.",
            host,
        )


def _invoke(server: str, build_pipeline, timeout: int | None = None):
    """Open a PSRP runspace on *server* and run the pipeline built by *build_pipeline*."""
    try:
        from pypsrp.powershell import PowerShell, RunspacePool
        from pypsrp.wsman import WSMan
    except ImportError as exc:  # pragma: no cover - environment without pypsrp
        raise RemotingError(ErrorCode.UNSUPPORTED, f"pypsrp not available: {exc}", server) from exc

    s = config.settings
    _validate_target(server)
    timeout = timeout or s.psrp_timeout
    try:
        wsman = WSMan(
            server,
            username=s.psrp_user,
            password=s.psrp_password,
            ssl=s.psrp_ssl,
            auth=s.psrp_auth,
            connection_timeout=timeout,
            operation_timeout=timeout,
            read_timeout=timeout + 10,
        )
        with wsman, RunspacePool(wsman) as pool:
            ps = PowerShell(pool)
            build_pipeline(ps)
            output = ps.invoke()
            # had_errors alone is not enough. Verified live on Server 2022:
            # `Get-DfsnRoot -Path <missing>` leaves had_errors False while
            # streams.error holds "The requested object could not be found."
            # -- a NON-TERMINATING error. Every such error was being dropped, so
            # a missing object came back as an empty success, indistinguishable
            # from a real empty result. This affects every run_cmdlet/run_script
            # tool, not just DFS.
            #
            # Only escalate when there is no output to return: a pipeline that
            # errored on some items but produced rows is a partial success, and
            # raising there would throw away good data.
            if ps.had_errors or (ps.streams.error and not output):
                messages = "; ".join(str(e) for e in ps.streams.error) or "unknown PowerShell error"
                raise classify_ps_error(messages, server)
            return output
    except RemotingError as exc:
        _log_failure(server, exc)
        raise
    except Exception as exc:
        err = classify_ps_error(str(exc), server)
        _log_failure(server, err)
        raise err from exc


def _log_failure(server: str, exc: RemotingError) -> None:
    """One compact WARNING per remote failure.

    Handled failures are returned inside the envelope's ``errors`` list, so
    without this a pod could be failing every call while its log looked clean.
    Emitted as a single line (never a multi-line traceback) so a log aggregator
    keeps it as one event.
    """
    logger.warning(
        "remote call failed on %s: %s", server, exc,
        extra={"event": "remote_failure", "target": server,
               "code": getattr(getattr(exc, "code", None), "value", "unknown"),
               "detail": str(exc)[:300]},
    )


# PowerShell's ConvertTo-Json renders a DateTime as the bare string
# "/Date(1774518021000)/" (epoch milliseconds, sometimes with a +ZZZZ offset).
# Verified live: ad_get_user returned whenCreated="/Date(1774518021000)/", so
# "when was my account created?" was unanswerable while every other attribute
# read fine.
_PS_DATE = re.compile(r"^/Date\((-?\d+)([+-]\d{4})?\)/$")


def _ps_date_to_iso(value: str) -> str:
    match = _PS_DATE.match(value)
    if not match:
        return value
    try:
        return datetime.fromtimestamp(int(match.group(1)) / 1000, timezone.utc).isoformat()
    except (ValueError, OSError, OverflowError):
        return value


def _flatten_scalars(obj):
    """Collapse .NET scalars that ConvertTo-Json expands into objects.

    Verified against a live Windows Server 2022 DHCP server: an IPAddress field
    such as a scope's ScopeId serializes as a 9-field object whose ``Address`` is
    a byte-reversed int (10.0.0.0 -> 10), so a caller reading ``ScopeId`` got the
    wrong value *and* ~10x the bytes. TimeSpan (LeaseDuration) and DateTime
    (``/Date(ms)/``) expand the same way. Collapse each to its string form so one
    tool's output can be fed straight into another tool's argument.
    """
    if isinstance(obj, list):
        return [_flatten_scalars(o) for o in obj]
    if isinstance(obj, str):
        return _ps_date_to_iso(obj) if obj.startswith("/Date(") else obj
    if not isinstance(obj, dict):
        return obj
    if "IPAddressToString" in obj:                      # System.Net.IPAddress
        return obj["IPAddressToString"]
    if "Ticks" in obj and "TotalSeconds" in obj:        # System.TimeSpan
        days, hours = obj.get("Days", 0), obj.get("Hours", 0)
        return f"{days}.{hours:02d}:{obj.get('Minutes', 0):02d}:{obj.get('Seconds', 0):02d}"
    if "DateTime" in obj and "value" in obj:            # System.DateTime
        return obj["DateTime"]
    return {k: _flatten_scalars(v) for k, v in obj.items()}


def _parse_json_output(output, server: str):
    text = "".join(str(o) for o in output).strip()
    if not text:
        return None
    # Ceiling, enforced where every response passes through. Without it a single
    # unbounded call can bury a model's whole context: dns_list_records was
    # measured at 31 KB for TWENTY rows before projection, so an unfiltered zone
    # was a real risk. The message names what to do next rather than just failing.
    cap = config.settings.max_response_bytes
    # Measure actual UTF-8 bytes, not code points. A domain with non-ASCII
    # display names/OUs (Hebrew, Cyrillic, CJK) has multi-byte chars, so len(text)
    # under-counts and a payload well past the byte cap could slip through.
    n_bytes = len(text.encode("utf-8"))
    if n_bytes > cap:
        raise RemotingError(
            ErrorCode.UNSUPPORTED,
            f"Response is {n_bytes:,} bytes, over the {cap:,}-byte cap. Narrow it: "
            f"use limit/offset to page, or a filter argument (name_filter, rr_type, "
            f"scope_id, search_base) to reduce rows at the source. Raise "
            f"MCP_MAX_RESPONSE_BYTES only if the caller can genuinely consume this much.",
            server,
        )
    try:
        return _flatten_scalars(json.loads(text))
    except json.JSONDecodeError as exc:
        raise RemotingError(
            ErrorCode.REMOTING_FAILURE, f"Non-JSON output from remote host: {exc}", server
        ) from exc


def run_cmdlet(
    server: str,
    cmdlet: str,
    params: dict | None = None,
    timeout: int | None = None,
    json_depth: int = 4,
    properties: list[str] | None = None,
):
    """Run a whitelisted cmdlet with protocol-level parameters; return parsed JSON.

    ``properties`` projects to an explicit field list on the DC instead of the
    ``*`` default. Prefer it whenever the caller knows which fields it needs: the
    default keeps every field the object has, which is how a 13-row root-hint
    query reached 36 KB. ``*`` remains the fallback, not the recommendation.
    """
    _check_whitelisted(cmdlet)

    def build(ps):
        ps.add_cmdlet(cmdlet)
        if params:
            ps.add_parameters(params)
        # Strip CIM/PSRemoting metadata before serializing. Get-* cmdlets that
        # return CIM objects (Get-DnsServerZone, Get-DhcpServerv4Scope, …) carry
        # a full CimClass definition tree per object; ConvertTo-Json expands it
        # into kilobytes of noise per row, blowing up tool output. Excluding the
        # metadata props keeps every real data field and cuts output ~10x.
        # ponytail: central projection; a tool needing finer shaping should use a
        # registered script with its own Select-Object.
        if properties:
            # Explicit projection: the DC returns only these fields. Nothing to
            # exclude, because nothing extra is selected in the first place.
            ps.add_cmdlet("Select-Object").add_parameter("Property", list(properties))
        else:
            ps.add_cmdlet("Select-Object").add_parameter("Property", "*").add_parameter(
                "ExcludeProperty", ["Cim*", "PSComputerName", "PSShowComputerName", "RunspaceId"]
            )
        ps.add_cmdlet("ConvertTo-Json").add_parameter("Depth", json_depth).add_parameter(
            "Compress", True
        )

    output = _invoke(server, build, timeout=timeout)
    return _parse_json_output(output, server)


def run_script(
    server: str,
    script_name: str,
    params: dict | None = None,
    timeout: int | None = None,
):
    """Run a registered fixed script (must emit JSON via ConvertTo-Json itself)."""
    body = _SCRIPTS.get(script_name)
    if body is None:
        raise RemotingError(ErrorCode.UNSUPPORTED, f"Unknown script: {script_name}")

    def build(ps):
        ps.add_script(body)
        if params:
            ps.add_parameters(params)

    output = _invoke(server, build, timeout=timeout)
    return _parse_json_output(output, server)


def run_command(server: str, command: str, timeout: int | None = None) -> str:
    """Run caller-supplied PowerShell text on *server* and return its text output.

    GATED ESCAPE HATCH — this is the one deliberate exception to the "user input
    is never script text" rule that governs run_cmdlet/run_script. It exists only
    to back the RDP-equivalent endpoint_exec tool, which is registered solely
    behind the write gate (MCP_ENABLE_WRITES + MCP_ENABLE_WRITES_ENDPOINT) and
    requires confirm == <computer>. Do NOT call this from any read tool.
    """
    def build(ps):
        ps.add_script(command)
        ps.add_cmdlet("Out-String")

    output = _invoke(server, build, timeout=timeout)
    return "".join(str(o) for o in output)


def as_list(data) -> list:
    """ConvertTo-Json collapses a single object to a dict — normalize to list."""
    if data is None:
        return []
    return data if isinstance(data, list) else [data]


# ---------------------------------------------------------------------------
# Multi-DC fan-out
# ---------------------------------------------------------------------------

def fan_out(
    servers: list[str],
    fn,
    timeout: int | None = None,
) -> tuple[dict[str, object], list[dict]]:
    """Run ``fn(server)`` against every server in parallel.

    Returns (results_by_server, errors). Unreachable/failing hosts contribute a
    structured error entry instead of failing the whole call.
    """
    s = config.settings
    timeout = timeout or s.psrp_timeout
    results: dict[str, object] = {}
    errors: list[dict] = []

    # NOT a `with` block: ThreadPoolExecutor.__exit__ calls shutdown(wait=True),
    # which blocks until every worker thread finishes — so a single DC hung in a
    # black-holed TCP connect (past the WSMan timeouts) would hold the whole call
    # open indefinitely, defeating the per-future timeout below. shutdown(wait=
    # False) lets us return as soon as we have collected (or timed out) every
    # result; the stragglers are daemon threads that die with the process.
    pool = ThreadPoolExecutor(max_workers=s.fanout_workers)
    try:
        futures = {srv: pool.submit(fn, srv) for srv in servers}
        for srv, fut in futures.items():
            try:
                results[srv] = fut.result(timeout=timeout + 15)
            except FutureTimeoutError:
                errors.append(RemotingError(ErrorCode.TIMEOUT, "fan-out timeout", srv).to_dict())
            except RemotingError as exc:
                exc.server = exc.server or srv
                errors.append(exc.to_dict())
            except Exception as exc:  # noqa: BLE001 - degrade gracefully per host
                errors.append(classify_ps_error(str(exc), srv).to_dict())
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    return results, errors


# DC-list cache: {(server, detailed): (monotonic_ts, value)}. Populated only by
# discovery — AD_DC_LIST is static config and needs no caching.
_DC_CACHE: dict[tuple, tuple[float, object]] = {}


def dc_list_cache_age(server: str | None = None, detailed: bool = False) -> float | None:
    """Seconds since the cached DC list was fetched, or None if not cached.

    Exposed so a tool can TELL the caller its DC list is not live — an operator
    acting on "which DCs exist" deserves to know the answer may be up to
    AD_DC_LIST_CACHE_TTL seconds stale.
    """
    import time
    entry = _DC_CACHE.get((server or config.settings.default_server, detailed))
    return None if entry is None else round(time.monotonic() - entry[0], 1)


def clear_dc_list_cache() -> None:
    _DC_CACHE.clear()


def list_domain_controllers(server: str | None = None, detailed: bool = False):
    """All DC hostnames — from AD_DC_LIST if set, else discovered via AD.

    ``detailed=True`` returns dicts with site and global-catalog flags instead of
    bare hostnames; the discovery call already fetches them and used to drop them,
    leaving no way to answer "which DCs are global catalogs / in which site".
    """
    import time

    s = config.settings
    if s.dc_list:
        return [{"name": h, "site": None, "isGlobalCatalog": None} for h in s.dc_list] \
            if detailed else list(s.dc_list)

    key = (server or s.default_server, detailed)
    ttl = s.dc_list_cache_ttl
    if ttl > 0:
        entry = _DC_CACHE.get(key)
        if entry and (time.monotonic() - entry[0]) < ttl:
            return entry[1]

    data = run_cmdlet(
        server or s.default_server,
        "Get-ADDomainController",
        {"Filter": "*"},
    )
    rows = as_list(data)
    if detailed:
        result = [
            {"name": dc.get("HostName"), "site": dc.get("Site"),
             "isGlobalCatalog": dc.get("IsGlobalCatalog"),
             "operatingSystem": dc.get("OperatingSystem")}
            for dc in rows if dc.get("HostName")
        ]
    else:
        result = [dc.get("HostName") for dc in rows if dc.get("HostName")]
    if ttl > 0:
        _DC_CACHE[key] = (time.monotonic(), result)
    return result
