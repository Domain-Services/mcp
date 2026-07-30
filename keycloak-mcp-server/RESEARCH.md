# Research — deltas that affect this server

Five searches, 2026-07-27. Only findings that change a decision are recorded.

## MCP 2025-11-25 (the revision we target) and the 2026-07-28 RC

- **`outputSchema` obliges `structuredContent`.** A tool declaring an output
  schema MUST return `structuredContent` on success, and clients SHOULD validate
  it against the schema. We declare `{"type":"object","additionalProperties":
  true}` on all 58 tools — technically conformant, semantically empty. Typing the
  `{success, data}` envelope is the fix.
  <https://blog.modelcontextprotocol.io/posts/2026-07-28-release-candidate/> (2026-07-28)
  <https://socket.dev/blog/mcp-spec-updated-to-add-structured-tool-output-and-improved-oauth-2-1-compliance>
- **RC lifts schemas to JSON Schema 2020-12** and allows `structuredContent` to
  be any JSON value, not only an object. It also forbids auto-dereferencing
  external `$ref` URIs. Our schemas are inline and shallow — no action, but do
  not introduce `$ref` to a URL.
- **Tasks moved from experimental core to an extension** in the RC. We use no
  Tasks API, so this is a non-issue; worth knowing before anyone reaches for it
  for the long-running `propose_change` flow.

## ToolAnnotations — the four hints

Shipped 2025-03-26; still the vocabulary hosts use to decide auto-approval.
<https://blog.modelcontextprotocol.io/posts/2026-03-16-tool-annotations/> (2026-03-16)
<https://sunpeak.ai/blogs/testing-mcp-tool-annotations/> (2026-07)

- Defaults when omitted are the **conservative** ones: `destructiveHint` defaults
  **true** and `openWorldHint` defaults **true**. Shipping no annotations means
  every one of our 16 read tools is treated as potentially destructive and
  externally-reaching, adding confirmation friction for `list_realms`.
- `destructiveHint`/`idempotentHint` are only meaningful when `readOnlyHint` is
  false. A tool cannot be both read-only and destructive.
- Destructive is broader than "deletes": revoking a token or overwriting a
  resource counts. That puts `regenerate_client_secret`, `reset_user_password`
  and `logout_*` in the destructive set even though nothing is deleted.
- `idempotentHint` affects whether clients **retry**. `create_*` is not
  idempotent (a retry makes a second object or a 409); `update_*` via PUT is.
  Getting this wrong causes duplicate resources on a flaky link.
- Hints are advisory and must not be treated as a security boundary — our gate,
  `confirm` and `confirm_target` remain the actual control.

## Anthropic, "Writing effective tools for agents" (2025-09-11)

<https://www.anthropic.com/engineering/writing-tools-for-agents>
<https://modelcontextprotocol.info/docs/tutorials/writing-effective-tools/>

- Any response that could be large needs **pagination, filtering or truncation
  with sensible defaults**. Claude Code caps tool responses at ~25 000 tokens.
  Our `list_admin_events` returns 4 418 tokens unbounded by default and
  `list_client_scopes` 3 997 — one realm with real data would blow past the cap.
- **Truncation should steer.** A truncated response ought to tell the agent how
  to narrow the next call. Our `_cap()` truncates silently, which is worse than
  either extreme: the model cannot tell a page from the population.
- Offering a concise vs detailed format lets the agent trade richness for cost —
  which is exactly what Keycloak's `briefRepresentation` already is.

## Keycloak 26.x paging parameters

<https://www.keycloak.org/docs-api/latest/rest-api/index.html>

The published OpenAPI descriptor is Preview status and parameter support shifts
between versions, so the advice is to check the running server rather than a
list. Measured against our own catalog (derived from the Admin API surface): of
148 read operations **18 declare `first`, 18 `max`, 11 `briefRepresentation`**;
of 75 list-shaped operations only 19 support any of them.

Consequence for the design: paging cannot be the only bound. The 56 list
operations without paging still need a **byte cap**, and that cap must say so in
a way the model can act on.
