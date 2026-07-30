# winfra-mcp-server — external research (deltas only)

Scope: what changed upstream (spec, FastMCP, Anthropic guidance, pypsrp) that bears
on this server's 96/143-tool, no-annotations, vacuous-outputSchema, FastMCP 3.4.4 /
protocol 2025-06-18 posture. Retrieval date for every claim below: 2026-07-27.

## 1. MCP spec: 2025-11-25 vs 2025-06-18, and the 2026-07-28 RC

2025-11-25 is the current final spec (published, confirmed live as of this
retrieval). Relevant changes vs 2025-06-18, per the official changelog:
- JSON Schema 2020-12 established as the default dialect for MCP schema
  definitions (SEP-1613) — direct hit on our `outputSchema` shape.
- Experimental "Tasks" utility for durable/long-running requests with polling
  and deferred result retrieval (SEP-1686) — relevant to any future
  long-running AD/GPO operation.
- Clarified that input validation errors must be Tool Execution Errors, not
  Protocol Errors, so the model can self-correct (SEP-1303).
- Auth hardening: OpenID Connect Discovery 1.0 support, incremental scope
  consent via `WWW-Authenticate`, OAuth Client ID Metadata Documents.
- Tool name guidance added (SEP-986/1603) — no annotations or output-schema
  requirement changed at this revision; ToolAnnotations already existed since
  2025-06-18 (schema/tool definitions, not new here).
Source: https://modelcontextprotocol.io/specification/2025-11-25/changelog (retrieved 2026-07-27)

A **2026-07-28 release candidate** exists and is real, not a hypothetical: locked
2026-05-21, final publication targeted 2026-07-28 (i.e., essentially now/imminent
relative to this audit). Headline changes: the protocol goes **stateless**
(SEP-2567: no more `initialize` handshake or `Mcp-Session-Id`, every request
carries protocol version/client identity in `_meta`), an Extensions framework,
MCP Apps, and deprecation of roots/sampling/logging in their current form.
Practical implication for us: our streamable-HTTP-behind-a-Route deployment
currently likely relies on session affinity; the 2026-07-28 model removes the
need for sticky sessions (round-robin-friendly), which is good news for our
OpenShift Route setup but is a **future migration**, not current spec.
Source: https://blog.modelcontextprotocol.io/posts/2026-07-28-release-candidate/ (retrieved 2026-07-27, via search snippet)

**Which version does FastMCP 3.4.4 implement?** Not sourced. The FastMCP
changelog entry for 3.4.4 (released 2026-07-08, per gofastmcp.com/changelog)
only documents an HTTP Host/Origin-guard regression fix and a Hugging Face
OAuth provider addition — it does not state a negotiated protocol version.

**Applies to us:** Our stated negotiated version (2025-06-18) is one revision
behind current (2025-11-25), and a stateless rewrite is landing imminently
(2026-07-28). The JSON Schema 2020-12 dialect requirement (2025-11-25) is
directly relevant to fixing our vacuous `outputSchema`.

**Action:** (1) Confirm via FastMCP's actual `initialize` response in a live
capture — do not trust either the "2025-06-18" label in our own docs or this
research — which version string the server currently emits. (2) Track the
2026-07-28 stateless rewrite as a deployment-relevant change for the OpenShift
Route/session-affinity design, but do not build against it yet — it is still
an RC as of this writing. (3) When fixing `outputSchema`, target JSON Schema
2020-12 dialect per SEP-1613.

## 2. Tool annotations: fields, defaults, trust model

Exact fields (from the MCP schema, `ToolAnnotations`): `title` (string, no
default), `readOnlyHint` (boolean, default `false`), `destructiveHint`
(boolean, default `false`), `idempotentHint` (boolean, default `false`),
`openWorldHint` (boolean, default `false`). These are **hints only** — the
spec is explicit that annotations are advisory/untrusted: a client MUST NOT
make security-critical decisions based solely on them, since a malicious or
buggy server can declare `readOnlyHint: true` on a destructive tool. They
exist to improve client UX (confirmation dialogs, filtering, display), not as
an enforcement mechanism.
Source: https://modelcontextprotocol.io/specification/2025-06-18/schema (ToolAnnotations section; retrieved 2026-07-27, summarized via fetch)

**Applies to us:** 0/96 tools declare any annotation, so every one of our
tools defaults to `readOnlyHint: false, destructiveHint: false,
idempotentHint: false` in any client that reads annotations at all — i.e. a
read-only GPO lookup tool is indistinguishable, by annotation, from a
domain-wide write. Since these are advisory-only, declaring them does **not**
by itself gate anything server-side — our actual write-gate enforcement (the
namespace-enable mechanism) must remain the real control regardless.

**Action:** Add `readOnlyHint=True, destructiveHint=False, idempotentHint=True/False
per-tool, openWorldHint=False` to the ~96 default (read) tools, and
`readOnlyHint=False, destructiveHint=True` (idempotent per-op) to the write
namespace tools. Treat this purely as a client-UX/filtering improvement, not
as a substitute for the existing write-gate.

## 3. Anthropic engineering guidance: tool count, descriptions, token budget

**"Writing effective tools for agents"** (engineering.anthropic.com, retrieved
2026-07-27):
- "More tools don't always lead to better outcomes" — too many or overlapping
  tools distract the agent from efficient strategies; build "a few thoughtful
  tools targeting specific high-impact workflows" rather than one tool per
  API endpoint.
- Tool descriptions are one of "the most effective" levers — write them like
  onboarding a new team member, precise naming (`user_id` not `user`).
- Concrete token budget cited: restrict tool **responses** to 25,000 tokens
  by default (Claude Code's own convention), with response-format flags
  letting the agent choose concise vs. detailed (their example: 206 tokens
  vs. 72 tokens for the same data).
- Consolidate overlapping tools: e.g. one `schedule_event` tool instead of
  separate `list_users`/`list_events`/`create_event`.
- Namespace by service and resource (`asana_projects_search` style); prefix
  vs. suffix namespacing measurably affects tool-selection accuracy.
Source: https://www.anthropic.com/engineering/writing-tools-for-agents (retrieved 2026-07-27)

**"Code execution with MCP"** (retrieved 2026-07-27): loading all tool
definitions up front is expensive — their example goes from 150,000 tokens to
2,000 tokens (98.7% reduction) by having the agent load tool definitions
on-demand from a filesystem-like tool directory instead of a flat catalogue,
plus an optional `search_tools` capability so the full catalogue is never
dumped into context. Executing code against the tools (rather than one
tool-call per step) also lets the agent filter/transform results locally
before they hit the model's context.
Source: https://www.anthropic.com/engineering/code-execution-with-mcp (retrieved 2026-07-27)

**Applies to us:** 96–143 tools at ~12.4k tokens of catalogue cost is exactly
the "too many, undifferentiated" pattern both posts warn about — no
namespacing signal (no tags), no consolidation (many single-purpose
GPO/DHCP/DNS/DFS read tools), and no ability for a client to load a subset
on-demand.

**Action:** (a) Group tools by resource/namespace using FastMCP `tags` (see
§4) so clients can request only the DNS or only the GPO subset — cuts
catalogue cost per session. (b) Audit tool descriptions for precision before
touching schemas — cheap, high-leverage per the guidance. (c) Consider
consolidating near-duplicate single-purpose read tools (e.g. per-object-type
GPO getters) into fewer parameterized tools, but only if usage data shows
agents mis-selecting among them — don't do this speculatively.

## 4. Tool filtering / progressive disclosure

FastMCP supports tag-based visibility: tag a tool at registration
(`@mcp.tool(tags={"admin","analytics"})`) and filter server-side with
`mcp.disable(tags={...})` / `mcp.enable(tags={...}, only=True)`. This is a
server-side, all-or-nothing-per-client filter (a given client connection
either sees a tool or doesn't) — not the same as Anthropic's `search_tools`
progressive-disclosure pattern, which is a design pattern for the *agent*
side (code execution against a directory of tool files), not an MCP-protocol
feature.
Source: https://gofastmcp.com/servers/tools (retrieved 2026-07-27)

There is no evidence found of a standardized MCP-protocol-level "tool
search"/lazy-tool-listing capability in the 2025-11-25 spec itself; the
progressive-disclosure pattern described in §3 is an application-level
pattern built on top of MCP (code execution + a `search_tools` helper tool),
not a wire-protocol feature.

**Applies to us:** We already have natural tags available (GPO/DHCP/DNS/DFS,
read/write) but declare none, so every client gets the full 96–143-tool
catalogue every time regardless of what it actually needs.

**Action:** Tag every tool by resource domain and by read/write; expose a
config knob (or per-Route/per-client-profile) so a client that only needs GPO
visibility can connect with `include_tags={"gpo"}` and skip DHCP/DNS/DFS
tools — directly reduces the 12.4k-token catalogue cost for narrow clients.
Do not attempt to build a custom `search_tools` layer unless the tag-based
filter proves insufficient in practice.

## 5. FastMCP 3.x features unused

- **ToolAnnotations**: set via `@mcp.tool(annotations=ToolAnnotations(...))`.
  See §2 for fields.
- **Tags + enable/disable**: see §4.
- **Output schema derivation**: FastMCP derives `outputSchema` from the
  Python return type annotation. A plain `dict`/Pydantic model/dataclass
  return type yields a real object schema; a primitive (`int`, `str`) gets
  wrapped under a `"result"` key. Our current vacuous
  `{"additionalProperties": true, "type": "object"}` schema on all 96 tools
  means every tool function is almost certainly typed to return a bare
  `dict`/`Any` with no Pydantic/TypedDict return annotation — FastMCP falls
  back to the untyped-object schema in that case.
  Source: https://gofastmcp.com/servers/tools (retrieved 2026-07-27)
- **Tool Transformation / `Tool.from_tool()`**: FastMCP has a
  transform mechanism to rename tools, modify descriptions, and reshape
  arguments, documented under "Tool Transformation" patterns. The specific
  `Tool.from_tool()` constructor signature was **not confirmed** by the pages
  fetched (the tool-transformation doc page describes the transform
  mechanism conceptually but the fetch did not surface the exact API for
  `Tool.from_tool()`).
  Source: https://gofastmcp.com/patterns/tool-transformation (retrieved 2026-07-27; partial — see Unverified)
- **Middleware / `Context` / resources / prompts**: not independently
  verified in this pass (out of the 10-fetch budget); treat as known-unused
  based on the audit's own tool inventory (0 resources/prompts reported) but
  do not cite FastMCP docs for their exact API here.

**Applies to us:** The single highest-leverage, cheapest fix is the
output-schema one: define a Pydantic model or TypedDict per tool's return
shape (or at least per tool family — e.g. one `GpoObjectResult` model reused
across GPO read tools) so `outputSchema` stops being vacuous. This is a typing
change in the tool functions, not a protocol or infra change.

**Action:** (1) Add Pydantic/TypedDict return annotations to tool functions,
starting with the highest-traffic read tools, to get real `outputSchema`
generation for free from FastMCP. (2) Add `ToolAnnotations` and `tags` in the
same pass since both are set in the same `@mcp.tool(...)` decorator call —
no separate migration needed. (3) Before using `Tool.from_tool()` for any
consolidation work, verify its exact signature directly against the
installed FastMCP 3.4.4 source (`python -c "import fastmcp; help(...)"`) —
this research did not confirm it from docs.

## 6. pypsrp RunspacePool: reuse, timeouts, Kerberos — flagged as thin

- `operation_timeout` (default 20s in WSMan) governs each individual WSMan
  operation and must be set lower than `read_timeout`, which governs how
  long pypsrp waits for the HTTP response before giving up.
- pypsrp added `idle_timeout` on `RunspacePool` to control remote pool idle
  expiry, plus `reconnection_retries`/`reconnection_backoff` for
  reconnection on failure.
- pypsrp has logic to fetch a fresh Kerberos ticket if the cached one expired
  and a password is available, but this is not guaranteed on all krb5
  implementations (noted MacOS/Heimdal persistence quirk).
- **Two known open reliability issues, not resolved as of retrieval**:
  (a) GitHub issue #203 — a RunspacePool stops accepting commands after
  roughly two minutes of inactivity even though the connection stays open;
  new pipelines can be created but `.invoke()` hangs/crashes. (b) GitHub
  issue #21 — a single timed-out command (ReadTimeout/ConnectTimeout) can
  permanently corrupt the RunspacePool: it can no longer execute commands or
  even close cleanly, leaking a process on the remote Windows host.
Source: https://github.com/jborean93/pypsrp/issues/203 and https://github.com/jborean93/pypsrp/issues/21 (retrieved 2026-07-27, via search snippets — not directly fetched/read in full)

**Applies to us:** This is exactly the failure mode a connection-pooling
prototype would hit in production: a pooled `RunspacePool` sitting idle
between MCP tool calls is documented (via open, unresolved GitHub issues) to
silently die after ~2 minutes of inactivity, and a single timeout on any one
call can permanently wedge the whole pool with a leaked process on the DC.

**Action:** Flagged — see Unverified below. Do not build a long-lived
`RunspacePool` reuse prototype on the assumption that pypsrp handles idle
timeout or Kerberos renewal gracefully. If pooling is pursued, it must
include: a max-idle-then-recycle policy well under 2 minutes, a
kill-and-recreate-on-any-timeout policy (never trust a pool after a timeout
error), and independent verification against the installed pypsrp version's
actual source/tests, not just these two GitHub issues.

## Unverified

The following must not be acted on without independent verification —
sourcing was incomplete within the 10-fetch/search budget:

- **Exact `Tool.from_tool()` signature and full capabilities** (rename args,
  hide params, combine multiple tools into one). The tool-transformation doc
  page was fetched but did not yield the exact API. Before using it in code,
  pull it directly from the installed `fastmcp` package (`inspect.signature`)
  or the FastMCP GitHub source.
- **FastMCP's `Context` object, middleware pipeline, and resources/prompts
  support** — not fetched in this pass at all; only inferred from the audit's
  own tool inventory. Do not cite this document as a source for their APIs.
- **Precisely which MCP protocol version string FastMCP 3.4.4 negotiates by
  default** — the FastMCP changelog page did not state this. Must be
  confirmed by capturing a live `initialize` response from the running
  `winfra-mcp-server`, not inferred from either this research or the
  server's own documentation claim of "2025-06-18."
- **pypsrp RunspacePool idle-timeout and corruption-on-timeout behavior**
  (§6) — sourced only from two GitHub issue titles/snippets returned by a web
  search, not from a direct read of the issues, the pypsrp source, or its
  official docs. Do not treat the "~2 minutes" figure or the "permanently
  corrupted, unable to close" behavior as confirmed for the specific pypsrp
  version this server pins — re-verify against
  https://github.com/jborean93/pypsrp/issues/203 and
  https://github.com/jborean93/pypsrp/issues/21 directly, and against the
  changelog at https://raw.githubusercontent.com/jborean93/pypsrp/master/CHANGELOG.md,
  before any pooling code is written.
