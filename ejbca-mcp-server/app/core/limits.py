"""Bounding a response by rows and by bytes, and saying so when it bites.

A truncated list that does not announce itself is the worst failure mode of a
PKI inventory tool: the model reports a page of 200 as "the certificates in
this CA". Every list tool routes through `cap`, whose `total` is the
pre-cap count — the house rule is that `total`, never `len(data)`, answers
"how many".
"""

from __future__ import annotations

import json

from app import config


def cap(items: list, *, more_available: bool = False,
        next_hint: str | None = None) -> tuple[list, int, bool, list[str]]:
    """Bound *items*. Returns (items, total, truncated, notes).

    Args:
        items: The rows to return.
        more_available: What the backend said about further rows, when it says
            anything (EJBCA's search returns `more_results`). Reported even
            when we did not cut anything ourselves — "not truncated by us" is
            not the same as "this is everything".
        next_hint: How to ask for the rest, in the backend's own terms.
    """
    settings = config.settings
    total = len(items)
    notes: list[str] = []
    truncated = False

    if total > settings.max_results:
        items = items[:settings.max_results]
        truncated = True
        notes.append(f"Row cap: {len(items)} of {total} rows returned "
                     f"(MCP_MAX_RESULTS={settings.max_results}).")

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
        truncated = True
        notes.append(f"Byte cap: {len(items)} of {total} rows returned "
                     f"(MCP_MAX_RESPONSE_BYTES={budget}).")

    if more_available:
        truncated = True
        notes.append("EJBCA reports further matching rows beyond this page.")

    if truncated:
        notes.append("This is a page, not a complete inventory; do not read it as a total.")
        if next_hint:
            notes.append(next_hint)
    return items, total, truncated, notes
