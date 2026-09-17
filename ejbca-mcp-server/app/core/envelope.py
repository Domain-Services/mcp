"""The house response envelope: data / total / truncated / errors /
target_server / collected_at.

Same shape as `winfra-mcp-server`, which `.claude/CLAUDE.md` names as the
monorepo standard, with one EJBCA-specific addition: `notes`, a list of plain
strings for things the caller must know about the *shape* of the answer
("EJBCA has more rows and this endpoint cannot page"). EJBCA's v1 search takes
a result cap but no offset, so `truncated` alone cannot say how to get the
rest.

Per the standard the envelope is documented ONCE in the server instructions,
never as a per-tool `outputSchema` (measured on winfra: per-tool schema doubled
the catalogue's token cost). The schema below names the fields and types only
the ones a client branches on.
"""

from __future__ import annotations

from datetime import datetime, timezone

from app import config

READ_RESULT = {
    "type": "object",
    "properties": {
        "data": {},
        "total": {"type": "integer"},
        "truncated": {"type": "boolean"},
        "errors": {"type": "array"},
        "notes": {"type": "array"},
        "target_server": {"type": "string"},
        "collected_at": {"type": "string"},
    },
    "required": ["data", "total", "truncated", "errors"],
}

# Error codes, in winfra's vocabulary. Three are EJBCA-specific: a PKI caller
# must be able to tell "this identity is not an administrator" from "it is, but
# lacks this rule", and a rejected argument from a backend failure.
#   NotFound             the object does not exist / is not visible
#   AccessDenied         authenticated, but missing the EJBCA access rule (403)
#   AuthenticationFailed EJBCA did not accept the client identity (401)
#   Unsupported          this EJBCA build does not implement the endpoint
#   InvalidInput         the arguments were rejected before or by EJBCA
#   Timeout              no answer within EJBCA_TIMEOUT
#   ConfigError          this server is not configured to reach EJBCA
#   BackendFailure       transport failure or 5xx
_CODES = {
    "not_found": "NotFound",
    "forbidden": "AccessDenied",
    "unauthorized": "AuthenticationFailed",
    "unsupported": "Unsupported",
    "invalid_params": "InvalidInput",
    "timeout": "Timeout",
    "config": "ConfigError",
    "unavailable": "BackendFailure",
    "error": "BackendFailure",
}


def code_for(raw: str | None) -> str:
    """Translate an EjbcaError.code into the envelope's vocabulary."""
    return _CODES.get(raw or "error", "BackendFailure")


def code_of(exc) -> str:
    """The envelope code for an exception. ValueError is caller error."""
    return code_for(getattr(exc, "code", None)
                    or ("invalid_params" if isinstance(exc, ValueError) else "error"))


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def ok(data, *, total: int | None = None, truncated: bool = False,
       notes: list[str] | None = None, errors: list[dict] | None = None) -> dict:
    """A successful envelope.

    Args:
        data: The payload.
        total: Row count BEFORE this server's caps — what "how many" means.
            Defaults to len(data) for a list, 1 for a single object. It is the
            count EJBCA returned, which is not always the population: where the
            two differ, a note says so.
        truncated: True when a page was cut, here or by EJBCA.
        notes: Shape caveats and how to ask for the rest.
        errors: Partial failures that did not sink the call.
    """
    if total is None:
        total = len(data) if isinstance(data, list) else (0 if data is None else 1)
    out = {"data": data, "total": total, "truncated": truncated,
           "errors": errors or [],
           "target_server": config.settings.ejbca_url or "",
           "collected_at": _now()}
    if notes:
        out["notes"] = notes
    return out


def fail(exc, *, notes: list[str] | None = None) -> dict:
    """A failed envelope: data is null, the reason is a typed error row."""
    out = {"data": None, "total": 0, "truncated": False,
           "errors": [{"server": config.settings.ejbca_url or "",
                       "code": code_of(exc), "message": str(exc)}],
           "target_server": config.settings.ejbca_url or "",
           "collected_at": _now()}
    if notes:
        out["notes"] = notes
    return out
