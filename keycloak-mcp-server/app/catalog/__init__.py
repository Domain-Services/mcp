"""Registry of read-only Keycloak Admin API operations.

``read_endpoints.json`` describes all 148 GET endpoints of the Admin API across
19 categories. It is data, not code: one generic ``keycloak_read`` tool
dispatches over it, so the whole read surface costs three tool schemas instead
of 148.

The endpoint table was derived from the MIT-licensed
https://github.com/paoloamato2/keycloak-mcp-server (c) 2026 Paolo Amato, by
AST-extracting the GET entries of its endpoint definitions. The 151 write
endpoints were dropped at extraction time — writes here go through Terraform.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from dataclasses import dataclass
from pathlib import Path

_DATA = Path(__file__).parent / "read_endpoints.json"

# Endpoints that return live credential material. Reading these would paste a
# production secret into an LLM context window and every transcript that touches
# it, so they are withheld unless KEYCLOAK_ALLOW_SECRET_READS is explicitly on.
SECRET_ENDPOINTS = frozenset({
    "get_client_secret",
    "get_rotated_client_secret",
    "get_client_registration_access_token",
    "list_client_initial_access_tokens",
    "list_user_credentials",
})

# Response keys scrubbed on the way out, whatever the endpoint. Defence in depth:
# a representation can carry a secret even when the endpoint is not "the secret
# endpoint" (e.g. a client representation includes "secret").
_REDACT_KEYS = frozenset({
    "secret", "value", "privatekey", "publickey", "certificate",
    "registrationaccesstoken", "credentials", "secretdata", "bindcredential",
    "clientsecret", "token",
})


@dataclass(frozen=True)
class Endpoint:
    name: str
    category: str
    description: str
    path: str
    path_params: tuple[dict, ...]
    query_params: tuple[dict, ...]

    @property
    def required_params(self) -> list[str]:
        return [p["name"] for p in (*self.path_params, *self.query_params) if p.get("required")]

    @property
    def optional_params(self) -> list[str]:
        return [p["name"] for p in (*self.path_params, *self.query_params) if not p.get("required")]

    def summary(self, detail: bool = False, with_category: bool = True) -> dict:
        """One row for a listing.

        Without *detail* the parameter lists are omitted: a caller scanning 38
        role operations is choosing a name, and can ask for the parameters of
        the one it picks. Repeating every parameter of every operation cost
        ~900-1150 tokens per category listing.
        """
        row = {"operation": self.name}
        if with_category:
            row["category"] = self.category      # redundant when it was the filter
        row["description"] = self.description
        if self.name in SECRET_ENDPOINTS:
            row["secret_bearing"] = True     # short, and safety-relevant
        if detail:
            row["required_params"] = self.required_params
            row["optional_params"] = self.optional_params
        return row

    def build(self, params: dict) -> tuple[str, dict]:
        """Resolve *params* into a concrete path and query dict.

        Raises:
            KeyError-free ValueError listing what is missing or unexpected — the
            model gets one actionable message instead of a stack trace.
        """
        missing = [p for p in self.required_params if params.get(p) in (None, "")]
        if missing:
            raise ValueError(
                f"{self.name} requires: {', '.join(missing)}. "
                f"Optional: {', '.join(self.optional_params) or 'none'}"
            )
        known = {p["name"] for p in (*self.path_params, *self.query_params)}
        unknown = [k for k in params if k not in known]
        if unknown:
            raise ValueError(
                f"{self.name} does not accept: {', '.join(sorted(unknown))}. "
                f"Accepts: {', '.join(sorted(known)) or 'none'}"
            )
        path = self.path
        for p in self.path_params:
            # safe="/" keeps group paths ("/eng/sub") intact while escaping
            # spaces and other characters that would corrupt the URL.
            value = urllib.parse.quote(str(params[p["name"]]), safe="/")
            path = path.replace("{" + p["name"] + "}", value)
        # A value that already starts with "/" (group paths) would otherwise
        # produce a double slash, which Keycloak 26.6 rejects as
        # "missingNormalization".
        path = re.sub(r"/{2,}", "/", path)
        query = {p["name"]: params[p["name"]] for p in self.query_params if p["name"] in params}
        return path, query


def _load() -> dict[str, Endpoint]:
    raw = json.loads(_DATA.read_text(encoding="utf-8"))
    out: dict[str, Endpoint] = {}
    for category, endpoints in raw.items():
        for e in endpoints:
            out[e["name"]] = Endpoint(
                name=e["name"], category=category, description=e["description"],
                path=e["path"], path_params=tuple(e["path_params"]),
                query_params=tuple(e["query_params"]),
            )
    return out


ENDPOINTS: dict[str, Endpoint] = _load()
CATEGORIES: dict[str, list[str]] = {}
for _e in ENDPOINTS.values():
    CATEGORIES.setdefault(_e.category, []).append(_e.name)
for _v in CATEGORIES.values():
    _v.sort()


def redact(value):
    """Recursively blank out credential-bearing keys in an Admin API response."""
    if isinstance(value, dict):
        return {
            k: ("***" if k.lower().replace("_", "") in _REDACT_KEYS and v else redact(v))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value


def search(query: str | None = None, category: str | None = None) -> list[Endpoint]:
    """Find operations by substring across name/description, and/or by category."""
    results = ENDPOINTS.values()
    if category:
        results = [e for e in results if e.category == category]
    if query:
        q = query.lower()
        results = [e for e in results if q in e.name.lower() or q in e.description.lower()]
    return sorted(results, key=lambda e: (e.category, e.name))
