"""check_upstream_connectivity — bounded probes from the NGINX host."""

from __future__ import annotations

from app.core.envelope import envelope
from app.core.errors import ErrorCode, NginxMcpError
from app.inventory import ServerEntry
from app.services import discovery, probe
from app.tools.base import guarded
from app.tools.registry import expose

_ORDER = ("dns", "tcp", "tls", "http")


def register_upstream_tools(mcp) -> None:
    @mcp.tool
    @expose("check_upstream_connectivity")
    @guarded("check_upstream_connectivity")
    def check_upstream_connectivity(
        server: ServerEntry,
        upstream_id: str | None = None,
        configured_host: str | None = None,
        port: int | None = None,
        checks: list[str] | None = None,
        http_path: str | None = None,
        scheme: str = "https",
        timeout: int = 5,
    ) -> dict:
        """Probe an approved upstream from the NGINX host itself.

        Runs up to four bounded checks in order, each reported separately: DNS
        resolution, TCP connect, TLS handshake with chain verification, and — only
        when explicitly enabled — a single HTTP request.

        **Only operator-approved destinations may be probed.** Name one by
        `upstream_id` from `list_servers`. `configured_host` accepts a host found
        in this server's NGINX configuration, but discovery is not approval: it
        must still map to an approved upstream entry or the call is rejected.
        Cloud metadata endpoints are refused unconditionally, including when a
        resolved address turns out to be one, and an upstream may pin its
        expected addresses so a hijacked name stops further probing.

        **These probes are not read-only.** They change nothing in NGINX, which
        is a different claim: a TCP connect opens a socket on the upstream, a TLS
        handshake costs it a key operation and lands in its logs, and an HTTP GET
        can fill a cache, fire a webhook or move a counter. HTTP is therefore off
        unless an operator enabled it for that destination and listed the exact
        paths; redirects are reported but never followed, since a redirect target
        has not been approved by anyone.

        Private RFC1918 addresses are legitimate upstreams and fully supported —
        approval is what governs, not address range.

        Args:
            server_id: A target from `list_servers`.
            upstream_id: An approved upstream id for this host.
            configured_host: A host seen in the NGINX config, mapped to an
                approved upstream before anything is sent.
            port: Port to probe; must be approved for that upstream.
            checks: Subset of `dns`, `tcp`, `tls`, `http`. Defaults to every
                check the upstream approves except `http`.
            http_path: An approved path for the HTTP check.
            scheme: `http` or `https` for the HTTP check.
            timeout: Per-check timeout in seconds, capped by the host's limit.
        """
        upstream = _resolve(server, upstream_id, configured_host, port)
        target_port = port if port is not None else upstream.ports[0]

        requested = [c.lower() for c in (checks or [c for c in _ORDER if c != "http"])]
        unknown = [c for c in requested if c not in _ORDER]
        if unknown:
            raise NginxMcpError(
                ErrorCode.INVALID_INPUT,
                f"Unknown check(s) {unknown}; valid: {list(_ORDER)}",
                server.id,
            )

        caps = discovery.capabilities(server)
        results: list[dict] = []
        errors: list[dict] = []
        stop = False

        for check in [c for c in _ORDER if c in requested]:
            if stop:
                results.append(
                    probe.unsupported(check, "Skipped: an earlier check in the chain failed.")
                )
                continue
            if not caps["tools"].get(f"probe_{check}", False):
                results.append(
                    probe.unsupported(
                        check, f"The host lacks the tooling for a {check} probe. Nothing was installed."
                    )
                )
                continue
            try:
                if check == "dns":
                    outcome = probe.probe_dns(server, upstream)
                    stop = outcome["outcome"] != "resolved"
                elif check == "tcp":
                    outcome = probe.probe_tcp(server, upstream, target_port, timeout)
                    stop = outcome["outcome"] != "open"
                elif check == "tls":
                    outcome = probe.probe_tls(server, upstream, target_port, timeout)
                else:
                    outcome = probe.probe_http(
                        server, upstream, target_port,
                        http_path or (upstream.http_paths[0] if upstream.http_paths else "/"),
                        scheme, timeout,
                    )
                results.append(outcome)
            except NginxMcpError as exc:
                errors.append(exc.to_dict())
                results.append(probe.failure_note(exc, check))
                if exc.code is ErrorCode.POLICY_REJECTED:
                    stop = True

        reachable = all(
            r.get("outcome") in {"resolved", "open", "handshake_ok"}
            for r in results
            if r.get("check") in {"dns", "tcp", "tls"} and r.get("outcome") != "not_run"
        ) and any(r.get("outcome") != "not_run" for r in results)

        return envelope(
            {
                "upstream": {
                    "id": upstream.id,
                    "host": upstream.host,
                    "port": target_port,
                    "approved_probes": list(upstream.allow),
                },
                "checks": results,
                "reachable": reachable,
            },
            server_id=server.id,
            operation="check_upstream_connectivity",
            params={"upstream_id": upstream.id, "port": target_port, "checks": requested},
            observations=[_describe(r) for r in results],
            errors=errors,
            limitations=[
                "These probes run as the diagnostic SSH account, not as the NGINX worker "
                "user, and without NGINX's resolver, proxy_bind, keepalive pool or "
                "proxy_ssl_* settings. A successful probe does not prove NGINX can reach "
                "the upstream, and a failed one does not prove it cannot.",
                "A single probe is a point-in-time sample. It cannot distinguish a hard "
                "outage from an intermittent one.",
                "TCP and TLS probes consume resources on the destination and appear in its "
                "logs. They are bounded, not free.",
            ],
        )


def _resolve(server: ServerEntry, upstream_id: str | None, configured_host: str | None, port: int | None):
    if upstream_id:
        return server.upstream(upstream_id)
    if configured_host:
        from app.inventory import validate_hostname

        host = validate_hostname(configured_host, "configured_host")
        return probe.resolve_configured_destination(server, host, port)
    raise NginxMcpError(
        ErrorCode.INVALID_INPUT,
        "Give either upstream_id or configured_host. Approved upstreams for this host "
        f"are: {[u.id for u in server.upstreams] or 'none configured'}.",
        server.id,
    )


def _describe(result: dict) -> str:
    check = result.get("check")
    outcome = result.get("outcome")
    if outcome == "not_run":
        return f"{check}: not run — {result.get('error', {}).get('message', 'no reason given')}"
    if check == "dns":
        return f"dns: {outcome} ({result.get('resolved')})"
    if check == "tcp":
        return f"tcp: {result.get('host')}:{result.get('port')} {outcome}"
    if check == "tls":
        return f"tls: {outcome}, protocol {result.get('protocol')}, verify {result.get('verify_text')}"
    return f"http: status {result.get('status')} in {result.get('time_total_s')}s"
