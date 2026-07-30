"""Read-only Keycloak/RHBK Admin API tools.

The full 148-endpoint read surface is reachable through ``keycloak_read``, which
dispatches over the catalog in ``app/catalog``. On top of it sit a few named
shortcuts for the operations used constantly, so the common questions cost one
tool call instead of a discovery round-trip.

Nothing here writes: the catalog contains GET endpoints only.
"""

from __future__ import annotations

import difflib
import json
import logging

from fastmcp import Context
from mcp.types import ToolAnnotations

from app import config
from app.catalog import CATEGORIES, ENDPOINTS, SECRET_ENDPOINTS, redact, search
from app.core import notify
from app.core.envelope import READ_RESULT
from app.services.keycloak_client import KeycloakError, client

logger = logging.getLogger(__name__)


def _ok(data, truncation: dict | None = None):
    """Success envelope. `truncation` is omitted entirely when nothing was cut."""
    out = {"success": True, "data": data}
    if truncation:
        out["truncation"] = truncation
    return out


def _err(exc):
    """Failure envelope carrying a machine-readable code.

    `error` stays a human-readable string; `error_code` and `retryable` let a
    caller decide whether to retry without parsing prose.
    """
    code = getattr(exc, "code", None) or (
        "invalid_params" if isinstance(exc, ValueError) else "error")
    return {"success": False, "error": str(exc), "error_code": code,
            "retryable": bool(getattr(exc, "retryable", False))}


def _paging_hint(endpoint, params: dict, returned: int) -> dict:
    """How the caller should ask for the rest, in their terms.

    A truncated response that does not say how to narrow the next call is worse
    than either extreme: the model cannot distinguish a page from the whole
    population, and silently reports the page as the total.
    """
    accepted = {p["name"] for p in (endpoint.query_params if endpoint else ())}
    hint: dict = {}
    if {"first", "max"} <= accepted:
        first = int(params.get("first") or 0)
        hint["next_params"] = {"first": first + returned, "max": params.get("max") or returned}
        hint["hint"] = ("More rows exist. Repeat with next_params to page, or add a "
                        "filter to narrow the result.")
    elif "search" in accepted:
        hint["hint"] = ("More rows exist and this operation does not page. Pass "
                        "'search' to narrow the result.")
    else:
        hint["hint"] = ("More rows exist and this operation supports neither paging "
                        "nor a filter. Narrow by realm or by a more specific operation.")
    return hint


def _cap(items, endpoint=None, params: dict | None = None):
    """Bound a response by rows and by bytes, and say so when it bites.

    Returns (payload, truncation) where truncation is None if nothing was cut.
    """
    settings = config.settings
    params = params or {}
    truncation: dict | None = None

    if isinstance(items, list):
        total_seen = len(items)
        if total_seen > settings.max_results:
            items = items[:settings.max_results]
            truncation = {"truncated": True, "reason": "row_limit",
                          "returned": len(items), "limit": settings.max_results}

        # Byte cap: rows are a poor proxy for size — 15 client scopes are 16 kB.
        budget = settings.max_response_bytes
        if items and len(json.dumps(items, default=str)) > budget:
            lo, hi = 0, len(items)
            while lo < hi:                       # largest prefix that fits
                mid = (lo + hi + 1) // 2
                if len(json.dumps(items[:mid], default=str)) <= budget:
                    lo = mid
                else:
                    hi = mid - 1
            items = items[:lo]
            truncation = {"truncated": True, "reason": "byte_limit",
                          "returned": len(items), "limit_bytes": budget}

        if truncation:
            truncation.update(_paging_hint(endpoint, params, truncation["returned"]))
        return items, truncation

    # Not a list: a single representation can still be huge (a full realm export).
    if items is not None:
        blob = json.dumps(items, default=str)
        if len(blob) > settings.max_response_bytes:
            return items, {"truncated": False, "oversized": True,
                           "bytes": len(blob), "limit_bytes": settings.max_response_bytes,
                           "hint": ("This single representation exceeds the response "
                                    "budget and was returned whole; expect it to crowd "
                                    "the context.")}
    return items, None


def _apply_defaults(endpoint, params: dict) -> tuple[dict, dict]:
    """Ask Keycloak for less by default, and say when we did.

    Two defaults, both only where the endpoint declares support and the caller
    has not chosen for itself:

    - ``briefRepresentation=true`` — a full realm representation is 4.5 kB of
      timeouts and flow bindings; the brief form is 135 B and keeps realm,
      displayName and enabled. Measured -98% on list_realms, -70% on
      list_identity_providers, -31% on list_users.
    - ``max = max_results + 1`` — bounds the work Keycloak does instead of
      fetching everything and discarding it here. The +1 is a probe: getting it
      back is how we know more rows exist and can say so.
    """
    accepted = {p["name"] for p in endpoint.query_params}
    params = dict(params)
    applied: dict = {}
    if "briefRepresentation" in accepted and "briefRepresentation" not in params:
        params["briefRepresentation"] = "true"
        applied["brief"] = True
    if "max" in accepted and "max" not in params:
        params["max"] = config.settings.max_results + 1
        applied["server_max"] = config.settings.max_results
    return params, applied


def execute_meta(operation: str, params: dict | None = None):
    """Run a catalog operation, returning (payload, truncation)."""
    endpoint = ENDPOINTS.get(operation)
    if endpoint is None:
        guesses = difflib.get_close_matches(operation, ENDPOINTS, n=5, cutoff=0.6) \
            or [e.name for e in search(operation)][:5]
        raise KeycloakError(
            f"Unknown operation {operation!r}."
            + (f" Did you mean: {', '.join(guesses)}?" if guesses else
               " Call list_keycloak_operations to discover them."),
            code="unknown_operation",
        )
    if operation in SECRET_ENDPOINTS and not config.settings.allow_secret_reads:
        raise KeycloakError(
            f"{operation} returns live credential material and is disabled. "
            "Set KEYCLOAK_ALLOW_SECRET_READS=true to enable it.",
            code="secret_blocked",
        )
    effective, applied = _apply_defaults(endpoint, params or {})
    path, query = endpoint.build(effective)
    # Hints are built from the caller's params, not our probe: suggesting
    # max=501 back to a caller who asked for a page of 10 would be nonsense.
    payload, truncation = _cap(client.get_path(path, query), endpoint, params or {})
    if applied.get("brief"):
        truncation = dict(truncation or {})
        truncation.setdefault("truncated", False)
        truncation["brief"] = True
        truncation["hint"] = (
            (truncation.get("hint", "") + " ").strip() + " "
            "Concise representations were requested; pass briefRepresentation=false "
            "for every field."
        ).strip()
    return redact(payload), truncation


def execute(operation: str, params: dict | None = None):
    """Run a catalog operation and return just the payload.

    Kept for internal callers (shortcuts, the catalog sweep) that do not surface
    a truncation notice of their own.
    """
    return execute_meta(operation, params)[0]


# Every tool here is a GET against one configured Keycloak. Saying so stops a
# host from prompting for confirmation before listing realms: omitted
# annotations default to destructiveHint=true and openWorldHint=true.
_READ = ToolAnnotations(readOnlyHint=True, destructiveHint=False,
                        idempotentHint=True, openWorldHint=False)


def register_read_tools(mcp):
    """Register the read-only Keycloak tools."""

    # ---------------------------------------------------------------- discovery
    @mcp.tool(annotations=_READ, tags={"read", "keycloak"},
              output_schema=READ_RESULT)
    def list_keycloak_operations(category: str | None = None, search_text: str | None = None,
                                 detail: bool = False) -> dict:
        """Discover the read operations available through `keycloak_read`.

        Covers the whole Keycloak Admin API read surface (148 operations across
        19 categories: clients, client_scopes, protocol_mappers, scope_mappings,
        roles, roles_by_id, client_role_mappings, users, groups, realms,
        identity_providers, authentication, certificates, key, component,
        organizations, attack_detection, client_initial_access,
        client_registration_policy).

        Args:
            category: Restrict to one category. Omit to see the category index.
            search_text: Substring matched against operation names and descriptions.
            detail: Include each operation's parameter lists. Off by default —
                listings are for choosing an operation; ask for detail on the one
                you pick, or search for it by name.
        """
        if not category and not search_text:
            return _ok({
                "categories": {c: len(names) for c, names in sorted(CATEGORIES.items())},
                "total_operations": len(ENDPOINTS),
                "hint": "Call again with category= or search_text= for operation details.",
            })
        found = search(search_text, category)
        if not found:
            return _err(ValueError(
                f"No operations match category={category!r} search_text={search_text!r}. "
                f"Categories: {', '.join(sorted(CATEGORIES))}"
            ))
        # A single match is what the caller is about to use: give it in full.
        full = detail or len(found) == 1
        rows = [e.summary(detail=full, with_category=not category) for e in found]
        if not full:
            return _ok(rows, {"truncated": False, "detail_omitted": True,
                              "hint": ("Parameter lists omitted. Call again with "
                                       "detail=true, or search_text=<operation> for "
                                       "one operation's parameters.")})
        return _ok(rows)

    @mcp.tool(annotations=_READ, tags={"read", "keycloak"},
              output_schema=READ_RESULT)
    async def keycloak_read(operation: str, params: dict | None = None,
                            ctx: Context = None) -> dict:
        """Run any read-only Keycloak Admin API operation from the catalog.

        Use `list_keycloak_operations` to find the operation name and its
        parameters. Credential-bearing fields are redacted from every response.

        Args:
            operation: Operation name, e.g. "get_client_service_account_user".
            params: Path and query parameters for the operation, e.g.
                {"realm": "corp", "client_uuid": "..."}.
        """
        # Metadata only — never the response body, which can carry user data.
        await notify(ctx, f"Admin API read: {operation}", level="debug",
                     operation=operation, params=sorted((params or {}).keys()))
        try:
            data, truncation = execute_meta(operation, params)
        except (KeycloakError, ValueError) as exc:
            await notify(ctx, f"Admin API read failed: {operation}", level="error",
                         operation=operation, detail=str(exc))
            return _err(exc)
        if truncation and truncation.get("truncated"):
            await notify(ctx, f"{operation} result was truncated", level="notice",
                         operation=operation, returned=truncation.get("returned"),
                         reason=truncation.get("reason"))
        return _ok(data, truncation)

    # ---------------------------------------------------------------- shortcuts
    @mcp.tool(annotations=_READ, tags={"read", "keycloak"},
              output_schema=READ_RESULT)
    def keycloak_health() -> dict:
        """Check connectivity and which realms the service account can see."""
        try:
            realms = execute("list_realms")
            return _ok({
                "url": config.settings.keycloak_url,
                "auth_realm": config.settings.keycloak_realm,
                "visible_realms": [r.get("realm") for r in realms or []],
                "read_operations": len(ENDPOINTS),
                "secret_reads_enabled": config.settings.allow_secret_reads,
            })
        except (KeycloakError, ValueError) as exc:
            return _err(exc)

    @mcp.tool(annotations=_READ, tags={"read", "keycloak"},
              output_schema=READ_RESULT)
    def list_realms() -> dict:
        """List realms visible to the service account."""
        try:
            realms, truncation = execute_meta("list_realms")
            return _ok([{"realm": r.get("realm"), "displayName": r.get("displayName"),
                         "enabled": r.get("enabled")} for r in realms or []], truncation)
        except (KeycloakError, ValueError) as exc:
            return _err(exc)

    @mcp.tool(annotations=_READ, tags={"read", "keycloak"},
              output_schema=READ_RESULT)
    def list_clients(realm: str, search_text: str | None = None) -> dict:
        """List clients in a realm, summarised.

        Args:
            realm: Realm name.
            search_text: Optional exact clientId filter.
        """
        fields = ("id", "clientId", "name", "enabled", "protocol", "publicClient",
                  "bearerOnly", "serviceAccountsEnabled", "standardFlowEnabled",
                  "directAccessGrantsEnabled", "redirectUris", "webOrigins")
        params = {"realm": realm}
        if search_text:
            params["clientId"] = search_text
        try:
            clients, truncation = execute_meta("list_clients", params)
            return _ok([{k: c[k] for k in fields if k in c} for c in clients or []],
                       truncation)
        except (KeycloakError, ValueError) as exc:
            return _err(exc)

    @mcp.tool(annotations=_READ, tags={"read", "keycloak"},
              output_schema=READ_RESULT)
    def get_client(realm: str, client_id: str) -> dict:
        """Get the full live configuration of one client by its clientId.

        Args:
            realm: Realm name.
            client_id: The clientId (not the internal UUID).
        """
        try:
            found = execute("list_clients", {"realm": realm, "clientId": client_id})
            if not found:
                return _err(KeycloakError(
                    f"No client with clientId={client_id!r} in realm {realm!r}"))
            return _ok(found[0])
        except (KeycloakError, ValueError) as exc:
            return _err(exc)

    @mcp.tool(annotations=_READ, tags={"read", "keycloak"},
              output_schema=READ_RESULT)
    def find_user(realm: str, search_text: str) -> dict:
        """Find users by username, email or name substring.

        Args:
            realm: Realm name.
            search_text: Substring matched against username, name and email.
        """
        try:
            users, truncation = execute_meta(
                "list_users", {"realm": realm, "search": search_text, "max": 50})
            return _ok([{"id": u.get("id"), "username": u.get("username"),
                         "email": u.get("email"), "enabled": u.get("enabled")}
                        for u in users or []], truncation)
        except (KeycloakError, ValueError) as exc:
            return _err(exc)

    @mcp.tool(annotations=_READ, tags={"read", "keycloak"},
              output_schema=READ_RESULT)
    def resolve_client_uuid(realm: str, client_id: str) -> dict:
        """Translate a clientId into the internal UUID most operations require.

        Args:
            realm: Realm name.
            client_id: The clientId, e.g. "payments-api".
        """
        try:
            found = execute("list_clients", {"realm": realm, "clientId": client_id})
            if not found:
                return _err(KeycloakError(
                    f"No client with clientId={client_id!r} in realm {realm!r}"))
            return _ok({"clientId": client_id, "client_uuid": found[0]["id"]})
        except (KeycloakError, ValueError) as exc:
            return _err(exc)
