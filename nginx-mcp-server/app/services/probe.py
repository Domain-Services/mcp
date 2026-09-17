"""Bounded network diagnostics run *from* the nginx host.

Policy first: a destination must be an approved ``upstream`` entry in the
inventory, on an approved port, with the specific probe type in its ``allow``
list. A destination discovered in the nginx configuration is still just a
candidate — ``resolve_configured_destination`` maps it to an approved entry or
refuses it. Discovery is not approval.

These probes are **not read-only**. A TCP connect opens a socket on the
upstream; a TLS handshake costs it a key operation and lands in its logs; an
HTTP GET can fill a cache, fire a webhook, or increment a counter. They change
nothing in nginx, which is a different claim. HTTP is therefore disabled unless
an operator enabled it for that destination *and* listed the exact paths.
"""

from __future__ import annotations

import ipaddress
import logging
import re

from app.core.errors import ErrorCode, NginxMcpError, PolicyError
from app.inventory import ServerEntry, UpstreamPolicy, assert_not_metadata
from app.services import ops
from app.services.result import CommandResult

logger = logging.getLogger(__name__)

_GETENT_LINE = re.compile(r"\A(?P<addr>\S+)\s+(?P<name>\S+)")
_CURL_SUMMARY = re.compile(
    r"curl_status:(?P<status>\d+) time:(?P<time>[\d.]+) redirects:(?P<redirects>\d+) "
    r"tlsverify:(?P<verify>\d+) remote:(?P<remote>\S+)"
)
_LOCATION_HEADER = re.compile(r"(?im)^location:\s*(?P<value>.+)$")
_TLS_VERIFY = re.compile(r"Verify return code:\s*(?P<code>\d+)\s*\((?P<text>[^)]*)\)")
_TLS_PROTOCOL = re.compile(r"Protocol\s*:\s*(?P<value>\S+)")
_TLS_CIPHER = re.compile(r"Cipher\s*:\s*(?P<value>\S+)")
_TLS_SUBJECT = re.compile(r"(?m)^\s*subject=(?P<value>.+)$")
_TLS_ISSUER = re.compile(r"(?m)^\s*issuer=(?P<value>.+)$")


def resolve_configured_destination(server: ServerEntry, host: str, port: int | None) -> UpstreamPolicy:
    """Map a destination found in the nginx config to an approved upstream.

    This is the gate between "the config mentions it" and "we may send it
    packets". A host that appears in a ``proxy_pass`` but not in the inventory is
    refused, with the approved list named so the operator can decide.
    """
    for upstream in server.upstreams:
        if upstream.host.lower() != host.lower():
            continue
        if port is None or port in upstream.ports:
            return upstream
        raise PolicyError(
            f"{host}:{port} appears in the configuration but port {port} is not approved "
            f"for upstream {upstream.id!r} (approved: {list(upstream.ports)}).",
            server.id,
        )
    raise PolicyError(
        f"{host} appears in the nginx configuration but is not an approved probe "
        f"destination on {server.id!r}. Approved: {[u.id for u in server.upstreams] or 'none'}. "
        "Discovery in a config is not approval.",
        server.id,
    )


def probe_dns(server: ServerEntry, upstream: UpstreamPolicy) -> dict:
    if not upstream.allows("dns"):
        raise PolicyError(f"DNS probing is not approved for {upstream.id!r}", server.id)
    result = ops.run_op(server, "probe_dns", upstream_id=upstream.id)
    addresses: list[str] = []
    for line in result.stdout.splitlines():
        match = _GETENT_LINE.match(line.strip())
        if match:
            address = match.group("addr")
            if address not in addresses:
                addresses.append(address)

    out: dict = {
        "check": "dns",
        "host": upstream.host,
        "resolved": addresses,
        "exit_status": result.exit_status,
        "outcome": "resolved" if addresses else "unresolved",
        "notes": [],
    }
    if not addresses:
        out["notes"].append(
            "The host did not resolve. That is an observation, not a diagnosis: it may be "
            "a DNS outage, a split-horizon zone, or a name that only nginx's resolver knows."
        )
        return out

    # Resolution is where an approved name can point somewhere it must not.
    for address in addresses:
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError:
            continue
        assert_not_metadata(parsed, "resolved address")
    if upstream.expected_addresses:
        unexpected = [a for a in addresses if a not in upstream.expected_addresses]
        if unexpected:
            out["notes"].append(
                f"Resolved to {unexpected}, which is not in the inventory's "
                f"expected_addresses {list(upstream.expected_addresses)}. Further probes to "
                "this destination are refused until the inventory is updated."
            )
            out["outcome"] = "unexpected_address"
            raise PolicyError(
                f"{upstream.host} resolved to {unexpected}, outside the pinned "
                f"expected_addresses for {upstream.id!r}.",
                server.id,
            )
    return out


def probe_tcp(server: ServerEntry, upstream: UpstreamPolicy, port: int, timeout: int) -> dict:
    if not upstream.allows("tcp"):
        raise PolicyError(f"TCP probing is not approved for {upstream.id!r}", server.id)
    result = ops.run_op(server, "probe_tcp", upstream_id=upstream.id, port=port, timeout=timeout)
    open_port = "tcp:open" in result.stdout
    return {
        "check": "tcp",
        "host": upstream.host,
        "port": port,
        "outcome": "open" if open_port else "closed_or_filtered",
        "exit_status": result.exit_status,
        "duration_ms": result.duration_ms,
        "notes": (
            []
            if open_port
            else [
                "A closed-or-filtered result does not distinguish a stopped service from a "
                "firewall drop; both look identical from a connect attempt."
            ]
        ),
    }


def probe_tls(server: ServerEntry, upstream: UpstreamPolicy, port: int, timeout: int) -> dict:
    if not upstream.allows("tls"):
        raise PolicyError(f"TLS probing is not approved for {upstream.id!r}", server.id)
    result = ops.run_op(server, "probe_tls", upstream_id=upstream.id, port=port, timeout=timeout)
    text = result.stdout

    verify = _TLS_VERIFY.search(text)
    out = {
        "check": "tls",
        "host": upstream.host,
        "port": port,
        "protocol": _match(_TLS_PROTOCOL, text),
        "cipher": _match(_TLS_CIPHER, text),
        "peer_subject": _match(_TLS_SUBJECT, text),
        "peer_issuer": _match(_TLS_ISSUER, text),
        "verify_code": int(verify.group("code")) if verify else None,
        "verify_text": verify.group("text") if verify else None,
        "outcome": "handshake_ok" if verify and verify.group("code") == "0" else "handshake_failed_or_untrusted",
        "exit_status": result.exit_status,
        "notes": [],
    }
    if verify and verify.group("code") != "0":
        out["notes"].append(
            f"Chain verification failed against this host's trust store ({verify.group('text')}). "
            "The handshake itself may still have completed; nginx applies its own "
            "proxy_ssl_verify setting, which may differ."
        )
    if not verify:
        out["notes"].append("No verify result in the openssl output; the handshake did not complete.")
    return out


def probe_http(
    server: ServerEntry, upstream: UpstreamPolicy, port: int, path: str, scheme: str, timeout: int
) -> dict:
    if not upstream.allows("http"):
        raise PolicyError(
            f"HTTP probing is not enabled for {upstream.id!r}. Even a GET can trigger "
            "application behaviour, so it is off unless enabled per destination.",
            server.id,
        )
    result = ops.run_op(
        server, "probe_http", upstream_id=upstream.id, port=port, path=path,
        scheme=scheme, timeout=timeout,
    )
    summary = _CURL_SUMMARY.search(result.stdout)
    location = _LOCATION_HEADER.search(result.stdout)

    out: dict = {
        "check": "http",
        "url": f"{scheme}://{upstream.host}:{port}{path}",
        "method": upstream.http_method,
        "status": int(summary.group("status")) if summary else None,
        "time_total_s": float(summary.group("time")) if summary else None,
        "remote": summary.group("remote") if summary else None,
        "tls_verify_result": int(summary.group("verify")) if summary else None,
        "redirect_location": location.group("value").strip() if location else None,
        "followed_redirects": False,
        "exit_status": result.exit_status,
        "notes": [
            "Redirects are reported, never followed: a redirect target has not been "
            "approved by policy and could point anywhere, including a metadata endpoint."
        ],
    }
    if out["status"] == 0 or out["status"] is None:
        out["notes"].append("No HTTP response was received within the timeout.")
    return out


def _match(pattern: re.Pattern[str], text: str) -> str | None:
    found = pattern.search(text)
    return found.group("value").strip() if found else None


def failure_note(exc: NginxMcpError, check: str) -> dict:
    """A refused or failed check, in the same shape as a successful one."""
    return {
        "check": check,
        "outcome": "not_run",
        "error": {"code": exc.code.value, "message": str(exc)},
    }


def unsupported(check: str, reason: str) -> dict:
    return {
        "check": check,
        "outcome": "not_run",
        "error": {"code": ErrorCode.UNSUPPORTED.value, "message": reason},
    }


def summarize_probe_result(result: CommandResult) -> dict:
    return {"exit_status": result.exit_status, "truncated": result.truncated}
