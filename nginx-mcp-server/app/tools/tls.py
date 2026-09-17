"""inspect_tls_certificate — public certificate metadata, never private keys."""

from __future__ import annotations

from app.core.envelope import envelope, err
from app.core.errors import ErrorCode, NginxMcpError
from app.inventory import ServerEntry, path_within_roots
from app.services import certs, discovery, nginx_parse, ops
from app.tools.base import guarded
from app.tools.registry import expose


def register_tls_tools(mcp) -> None:
    @mcp.tool
    @expose("inspect_tls_certificate")
    @guarded("inspect_tls_certificate")
    def inspect_tls_certificate(
        server: ServerEntry,
        cert_id: str | None = None,
        cert_path: str | None = None,
        include_chain: bool = True,
    ) -> dict:
        """Inspect a public TLS certificate configured on this host.

        Returns subject, issuer, validity window, days until expiry, serial,
        SHA-256 fingerprint, subject alternative names, and — with
        `include_chain` — the subjects and issuers of the other certificates in
        the same bundle file.

        Select a certificate by `cert_id` from this tool's own discovery list
        (call it with no arguments to get one), or by `cert_path`, which must be
        a path that appears as an `ssl_certificate` in the effective
        configuration *and* fall inside this host's approved certificate roots.
        Both conditions are required; a path that is merely inside a root but
        not referenced by NGINX is rejected, and so is a referenced path outside
        every root.

        Private keys are never read. `ssl_certificate_key` paths are reported by
        `list_virtual_hosts` as configuration facts, and the read operations
        refuse any path that looks like key material regardless of how it was
        selected.

        Args:
            server_id: A target from `list_servers`.
            cert_id: An id from this tool's discovery list.
            cert_path: A configured `ssl_certificate` path within an approved root.
            include_chain: Also return the bundle's other certificates.
        """
        discovery.require(server, "inspect_tls_certificate", "Certificate inspection")
        parsed, _exit, notes = discovery.effective_config(server)
        configured = nginx_parse.certificate_paths(parsed)

        if not cert_id and not cert_path:
            for entry in configured:
                entry["within_approved_roots"] = path_within_roots(
                    entry["path"], server.certificate_roots + server.nginx.config_roots
                )
            return envelope(
                {"certificates": configured, "inspected": None},
                server_id=server.id,
                operation="inspect_tls_certificate",
                total=len(configured),
                observations=[
                    f"{len(configured)} distinct ssl_certificate path(s) in the effective "
                    "configuration. Re-call with a cert_id to inspect one."
                ],
                limitations=notes
                + [
                    "This lists what the configuration references. A path with "
                    "within_approved_roots=false cannot be read until an operator adds its "
                    "root to the inventory."
                ],
            )

        target = _select(server, configured, cert_id, cert_path)
        resolved, resolution_notes = _resolve_and_recheck(server, target["path"])

        result = ops.run_op(server, "cert_info", path=resolved)
        failure = ops.classify_failure(result, server, f"reading certificate {resolved}")
        if failure is not None and not result.stdout.strip():
            raise failure

        certificate, parse_notes = certs.parse_cert_info(result.stdout)
        certificate["path"] = target["path"]
        certificate["resolved_path"] = resolved
        certificate["cert_id"] = target["cert_id"]
        certificate["source"] = target.get("source")

        chain = []
        chain_errors: list[dict] = []
        if include_chain:
            try:
                chain_result = ops.run_op(server, "cert_chain", path=resolved)
                chain = certs.parse_chain(chain_result.stdout)
            except NginxMcpError as exc:
                chain_errors.append(exc.to_dict())

        days = certificate.get("days_until_expiry")
        observations = [f"Certificate subject: {certificate.get('subject') or 'unreadable'}."]
        if days is not None:
            observations.append(
                f"Expires {certificate.get('not_after')} — {days} day(s) from now."
                if days >= 0
                else f"EXPIRED {abs(days)} day(s) ago ({certificate.get('not_after')})."
            )

        return envelope(
            {"inspected": certificate, "chain": chain, "chain_length": len(chain)},
            server_id=server.id,
            operation="inspect_tls_certificate",
            params={"cert_id": target["cert_id"], "cert_path": target["path"]},
            exit_status=result.exit_status,
            observations=observations,
            errors=chain_errors
            + (
                [err(ErrorCode.PARSING_INCOMPLETE, "; ".join(parse_notes), server.id)]
                if parse_notes
                else []
            ),
            limitations=notes
            + resolution_notes
            + [
                "This is the file on disk. Which certificate a client actually receives "
                "depends on SNI and the server block NGINX matches; a host with several "
                "certificates may serve a different one than this.",
                "Chain completeness here reflects the bundle file's contents, not what NGINX "
                "sends on the wire.",
            ],
        )


def _select(server: ServerEntry, configured: list[dict], cert_id: str | None, cert_path: str | None) -> dict:
    if cert_id:
        for entry in configured:
            if entry["cert_id"] == cert_id:
                return entry
        raise NginxMcpError(
            ErrorCode.NOT_FOUND,
            f"No certificate with cert_id {cert_id!r} in the current configuration. "
            "Call this tool with no arguments to list them.",
            server.id,
        )
    assert cert_path is not None
    for entry in configured:
        if entry["path"] == cert_path:
            return entry
    # Discovery is the approval list here: a path nginx does not reference is
    # not a certificate this server will read, whatever roots allow.
    raise NginxMcpError(
        ErrorCode.POLICY_REJECTED,
        f"{cert_path!r} is not referenced as an ssl_certificate in the effective "
        f"configuration on {server.id}. Only configured certificates can be inspected.",
        server.id,
    )


def _resolve_and_recheck(server: ServerEntry, path: str) -> tuple[str, list[str]]:
    """Resolve symlinks on the host, then re-apply the approved-roots check.

    The textual root check happens before the read, but `/etc/nginx/ssl/site.pem`
    can be a symlink to `/root/.ssh/id_rsa`. Resolving on the host and
    re-checking the resolved path is what closes that.
    """
    notes: list[str] = []
    result = ops.run_op(server, "resolve_path", path=path)
    resolved = path
    for line in result.stdout.splitlines():
        if line.startswith("resolved:"):
            resolved = line[len("resolved:") :].strip()
        elif line.startswith("stat:") and "unavailable" not in line:
            notes.append(f"Target file: {line[len('stat:'):].strip()}")

    if resolved != path:
        notes.append(f"{path} is a symlink to {resolved}; the resolved path was re-validated.")
        roots = server.certificate_roots + server.nginx.config_roots
        if not path_within_roots(resolved, roots):
            raise NginxMcpError(
                ErrorCode.POLICY_REJECTED,
                f"{path} resolves to {resolved}, which is outside the approved roots "
                f"{list(roots)}. Refusing to read it.",
                server.id,
            )
    return resolved, notes
