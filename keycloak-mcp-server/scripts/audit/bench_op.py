"""Measure what a real Admin API call costs: latency, bytes, tokens, rows.

Runs against a live Keycloak — start one with `KEEP=1 ./tests/e2e/run_e2e.sh`,
which leaves a seeded 26.6 container up, then:

    E2E_WORK=tests/e2e/.work python scripts/audit/bench_op.py
    E2E_WORK=tests/e2e/.work python scripts/audit/bench_op.py --json reports/bench.json

Cold is the first call of a fresh process (new TLS handshake, token fetch);
warm is the median of the rest. The gap between them is what connection reuse
and context caching would recover.
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

REALM = "corp"
WARM_ROUNDS = 7


def estimate_tokens(text: str) -> int:
    return (len(text) + 3) // 4


# (label, operation, params-builder). One shortcut-equivalent plus one operation
# per category, matching what the audit plan asks to baseline.
CASES = [
    ("realms", "list_realms", lambda f: {}),
    ("clients", "list_clients", lambda f: {"realm": REALM}),
    ("client.get", "list_clients", lambda f: {"realm": REALM, "clientId": "payments-api"}),
    ("users", "list_users", lambda f: {"realm": REALM}),
    ("users.search", "list_users", lambda f: {"realm": REALM, "search": "alice"}),
    ("groups", "list_groups", lambda f: {"realm": REALM}),
    ("roles", "list_realm_roles", lambda f: {"realm": REALM}),
    ("client_scopes", "list_client_scopes", lambda f: {"realm": REALM}),
    ("protocol_mappers", "list_client_protocol_mappers",
     lambda f: {"realm": REALM, "client_uuid": f["client_uuid"]}),
    ("scope_mappings", "get_client_scope_mappings_all",
     lambda f: {"realm": REALM, "client_uuid": f["client_uuid"]}),
    ("idps", "list_identity_providers", lambda f: {"realm": REALM}),
    ("auth_flows", "list_auth_flows", lambda f: {"realm": REALM}),
    ("components", "list_components", lambda f: {"realm": REALM}),
    ("keys", "get_realm_keys", lambda f: {"realm": REALM}),
    ("realm", "get_realm", lambda f: {"realm": REALM}),
    ("events", "list_admin_events", lambda f: {"realm": REALM}),
    ("sessions", "list_client_user_sessions",
     lambda f: {"realm": REALM, "client_uuid": f["client_uuid"]}),
    ("attack_detection", "get_user_brute_force_status",
     lambda f: {"realm": REALM, "user_id": f["user_id"]}),
]


def bench(execute, fixtures) -> list[dict]:
    rows = []
    for label, op, build in CASES:
        try:
            params = build(fixtures)
        except KeyError as exc:
            rows.append({"label": label, "operation": op, "error": f"fixture {exc}"})
            continue

        timings = []
        payload = None
        for i in range(WARM_ROUNDS + 1):
            start = time.perf_counter()
            try:
                payload = execute(op, params)
            except Exception as exc:  # noqa: BLE001 - recorded, not raised
                rows.append({"label": label, "operation": op, "error": str(exc)[:120]})
                payload = None
                break
            timings.append((time.perf_counter() - start) * 1000)
        if payload is None and not timings:
            continue

        blob = json.dumps(payload, separators=(",", ":"), default=str)
        rows.append({
            "label": label,
            "operation": op,
            "cold_ms": round(timings[0], 1),
            "warm_ms": round(statistics.median(timings[1:]), 1) if len(timings) > 1 else None,
            "bytes": len(blob),
            "tokens": estimate_tokens(blob),
            "rows": len(payload) if isinstance(payload, list) else 1,
        })
    return rows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", help="write raw rows here")
    args = ap.parse_args()

    work = Path(os.environ.get("E2E_WORK", REPO / "tests/e2e/.work"))
    os.environ.setdefault("KEYCLOAK_URL", "https://localhost:18443")
    os.environ.setdefault("KEYCLOAK_REALM", "master")
    os.environ.setdefault("KEYCLOAK_CLIENT_ID", "mcp-readonly")
    os.environ.setdefault("KEYCLOAK_CLIENT_SECRET", "e2e-secret")
    os.environ.setdefault("KEYCLOAK_CA_BUNDLE", str(work / "kc/certs/tls.crt"))
    os.environ.setdefault("LOG_LEVEL", "ERROR")

    from app.tools.keycloak_read import execute

    clients = execute("list_clients", {"realm": REALM, "clientId": "payments-api"})
    users = execute("list_users", {"realm": REALM, "search": "alice"})
    fixtures = {}
    if clients:
        fixtures["client_uuid"] = clients[0]["id"]
    if users:
        fixtures["user_id"] = users[0]["id"]

    rows = bench(execute, fixtures)
    ok = [r for r in rows if "error" not in r]

    print(f"{'case':20s} {'cold ms':>8s} {'warm ms':>8s} {'bytes':>8s} {'tokens':>7s} {'rows':>5s}")
    for r in rows:
        if "error" in r:
            print(f"{r['label']:20s} {'-':>8s} {'-':>8s}   {r['error'][:40]}")
            continue
        print(f"{r['label']:20s} {r['cold_ms']:8.1f} "
              f"{(r['warm_ms'] if r['warm_ms'] is not None else 0):8.1f} "
              f"{r['bytes']:8d} {r['tokens']:7d} {r['rows']:5d}")

    if ok:
        print(f"\ntotals: cold {sum(r['cold_ms'] for r in ok):.0f}ms  "
              f"warm {sum(r['warm_ms'] or 0 for r in ok):.0f}ms  "
              f"{sum(r['bytes'] for r in ok)} bytes  "
              f"{sum(r['tokens'] for r in ok)} tokens")

    if args.json:
        Path(args.json).write_text(json.dumps(rows, indent=1) + "\n")
        print(f"wrote {args.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
