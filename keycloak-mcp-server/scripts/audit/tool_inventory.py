"""Measure what every tool definition costs the model, before it does anything.

`tools/list` is sent on every conversation, so each tool's name, description and
JSON Schema is a fixed context tax. This reports that tax per tool, and whether
the definition carries the metadata a client needs to reason about safety
(ToolAnnotations) or to parse the result (outputSchema).

    python scripts/audit/tool_inventory.py                 # default profile
    python scripts/audit/tool_inventory.py --writes-all    # every gate open
    python scripts/audit/tool_inventory.py --json out.json
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

NAMESPACES = ("realm", "user", "group", "client", "role", "idp", "auth", "session", "authz")


def estimate_tokens(text: str) -> int:
    """~4 characters per token. Good enough to compare before and after.

    Deliberately not tiktoken: this is a relative measure used for the same
    strings on both sides of a change, and an extra dependency for a constant
    factor would buy nothing.
    """
    return (len(text) + 3) // 4


async def collect() -> list[dict]:
    import app.main as m

    rows = []
    for tool in await m.mcp._list_tools():
        schema = tool.parameters or {}
        annotations = getattr(tool, "annotations", None)
        definition = {
            "name": tool.name,
            "description": tool.description or "",
            "inputSchema": schema,
        }
        # Annotations and outputSchema travel in tools/list too, so they belong
        # in the measurement or a "free" change looks free when it is not.
        if annotations is not None:
            definition["annotations"] = (
                annotations.model_dump(exclude_none=True)
                if hasattr(annotations, "model_dump") else str(annotations))
        if getattr(tool, "output_schema", None):
            definition["outputSchema"] = tool.output_schema
        blob = json.dumps(definition, separators=(",", ":"), default=str)
        rows.append({
            "name": tool.name,
            "bytes": len(blob),
            "tokens": estimate_tokens(blob),
            "desc_tokens": estimate_tokens(tool.description or ""),
            "schema_tokens": estimate_tokens(json.dumps(schema, separators=(",", ":"))),
            "params": len(schema.get("properties", {})),
            "annotations": bool(annotations and any(
                getattr(annotations, f, None) is not None
                for f in ("readOnlyHint", "destructiveHint", "idempotentHint",
                          "openWorldHint"))),
            "output_schema": bool(getattr(tool, "output_schema", None)),
            "tags": sorted(getattr(tool, "tags", set()) or set()),
        })
    return sorted(rows, key=lambda r: -r["tokens"])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--writes-all", action="store_true",
                    help="open every write gate (values-writes-all.yaml)")
    ap.add_argument("--json", help="also write the raw rows here")
    args = ap.parse_args()

    os.environ.setdefault("KEYCLOAK_URL", "https://audit.invalid")
    os.environ.setdefault("LOG_LEVEL", "ERROR")
    if args.writes_all:
        os.environ["MCP_ENABLE_WRITES"] = "true"
        for ns in NAMESPACES:
            os.environ[f"MCP_ENABLE_WRITES_{ns.upper()}"] = "true"

    rows = asyncio.run(collect())
    total_tokens = sum(r["tokens"] for r in rows)
    total_bytes = sum(r["bytes"] for r in rows)
    profile = "writes-all" if args.writes_all else "default"

    print(f"profile={profile}  tools={len(rows)}  "
          f"tools/list ≈ {total_tokens} tokens ({total_bytes} bytes)")
    print(f"  with ToolAnnotations: {sum(1 for r in rows if r['annotations'])}/{len(rows)}")
    print(f"  with outputSchema:    {sum(1 for r in rows if r['output_schema'])}/{len(rows)}")
    print(f"  with tags:            {sum(1 for r in rows if r['tags'])}/{len(rows)}")
    print()
    print(f"{'tool':38s} {'tok':>6s} {'desc':>6s} {'schema':>7s} {'params':>6s} ann out")
    for r in rows:
        print(f"{r['name']:38s} {r['tokens']:6d} {r['desc_tokens']:6d} "
              f"{r['schema_tokens']:7d} {r['params']:6d} "
              f"{'y' if r['annotations'] else '-':>3s} {'y' if r['output_schema'] else '-':>3s}")

    if args.json:
        Path(args.json).write_text(json.dumps(
            {"profile": profile, "total_tokens": total_tokens,
             "total_bytes": total_bytes, "tools": rows}, indent=1) + "\n")
        print(f"\nwrote {args.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
