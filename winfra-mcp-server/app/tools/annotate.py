"""Apply MCP ToolAnnotations and tags to every registered tool, in one place.

The alternative is editing ~96 `@mcp.tool()` decorators and keeping them in sync
by hand; FastMCP's Tool objects are mutable Pydantic models, so the whole
catalogue can be annotated after registration from facts we already hold:

  * read vs write  -> gate.WRITE_CATALOG (the same source the gate itself uses,
                      so annotations cannot drift from the gate's opinion)
  * destructive    -> the `destructive` flag that catalogue already records
  * namespace      -> the tool-name prefix

Annotations are advisory hints for clients — they do not enforce anything here.
The enforcement remains the write gate: a gate-closed tool is never registered,
so `readOnlyHint` can never be the only thing standing between a model and a
mutation.

Tags exist so a client can be served a subset (`include_tags`/`exclude_tags`)
instead of all 96 definitions: a DNS-only client has no reason to pay for the
27 GPO tools.
"""

from __future__ import annotations

from mcp.types import ToolAnnotations

from app.remoting.gate import WRITE_CATALOG

_NAMESPACE_PREFIXES = ("ad", "dns", "dhcp", "dfsr", "dfsn", "gpo", "endpoint")

# Tools that routinely take many seconds: fan-outs across DCs, or a per-object
# loop on the DC. Tagged so a latency-sensitive client can exclude them.
_SLOW = {
    "gpo_search", "gpo_analyze", "gpo_inventory", "gpo_version_drift",
    "endpoint_collect", "ad_locked_out_users", "ad_replication_status",
    "ad_stale_accounts", "dhcp_domain_scope_health", "dns_zone_serial_drift",
    "dfsr_health", "dfsr_backlog",
}

# Reads that hit exactly one host and return a small fixed shape: safe to retry.
_IDEMPOTENT_WRITE_HINT = {"dfsr_force_poll", "dhcp_replicate_failover", "dfsr_force_sync"}

# GitOps tools that mutate local files / git / Bitbucket. They register with a
# bare @mcp.tool() (not @write_tool), so they never land in WRITE_CATALOG and
# were annotated readOnlyHint=True — telling a client that push-commit / open-PR
# tools are safe reads. Value = destructive?  gpo_sync_repo is deliberately NOT
# here: it is a git pull that mirrors origin, a read-side refresh.
_CORE_WRITE_TOOLS = {
    "gpo_create_file": False,
    "gpo_update_setting": False,
    "gpo_add_setting": False,
    "gpo_delete_setting": True,
    "gpo_commit_changes": False,
    "gpo_commit_branch_changes": False,
    "gpo_create_feature_branch": False,
    "gpo_create_pull_request": False,
    "gpo_submit_change_request": False,
}


def _namespace(name: str) -> str:
    head = name.split("_", 1)[0]
    return head if head in _NAMESPACE_PREFIXES else "core"


def _write_index() -> dict[str, bool]:
    """tool name -> destructive?, from the gate's catalogue plus the core writers."""
    index = {
        entry["tool"]: bool(entry.get("destructive"))
        for entries in WRITE_CATALOG.values()
        for entry in entries
    }
    for name, destructive in _CORE_WRITE_TOOLS.items():
        index.setdefault(name, destructive)
    return index


async def apply_annotations_and_tags(mcp) -> dict[str, int]:
    """Annotate + tag every registered tool. Returns counts for logging."""
    writes = _write_index()
    tools = await mcp._list_tools()
    annotated = 0

    for tool in tools:
        ns = _namespace(tool.name)
        is_write = tool.name in writes
        destructive = writes.get(tool.name, False)

        # MEASURED COST (96 tools, chars/4 estimate):
        #   no annotations            16,151 tok
        #   readOnlyHint only         17,015 tok  (+5.4%)
        #   + destructiveHint         17,591 tok  (+8.9%)
        #   + idempotent + openWorld  18,647 tok  (+15.5%)
        # Annotations are advisory hints the spec says clients MUST NOT trust for
        # security, so the last two buy little here: every exposed tool is a read
        # (writes are unregistered when the gate is closed) and the domain is
        # closed by construction. Carry the two that change client behaviour —
        # read-vs-write and destructive — and skip the 1,056 tokens of the rest.
        annotations = {"readOnlyHint": not is_write}
        if is_write:
            annotations["destructiveHint"] = destructive
            annotations["idempotentHint"] = tool.name in _IDEMPOTENT_WRITE_HINT
        tool.annotations = ToolAnnotations(**annotations)
        tags = {ns, "write" if is_write else "read"}
        if destructive:
            tags.add("destructive")
        if tool.name in _SLOW:
            tags.add("slow")
        tool.tags = tags
        annotated += 1

    return {
        "annotated": annotated,
        "read": sum(1 for t in tools if t.name not in writes),
        "write": sum(1 for t in tools if t.name in writes),
    }
