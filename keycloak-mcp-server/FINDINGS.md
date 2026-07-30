# Findings — keycloak-mcp-server audit

Verdicts: **FIX** (change it), **OK** (measured, leave it), **DROP** (remove),
**ASK** (needs a decision that is not mine).

Savings are estimates against `BASELINE.md`; each becomes a measured row in
`LEDGER.md` when the change lands.

---

## A. Correctness — do first

### A1. `_cap()` truncates silently — FIX (correctness, not cost)
`app/tools/keycloak_read.py::_cap` slices to `max_results` (default 500) and
returns a bare list. Nothing says the list was cut. A model asked "how many
clients are in this realm?" counts the rows it received and answers 500 — a
page reported as the population. Anthropic's guidance is explicit that a
truncated response must steer the next call.

Fix: return an envelope carrying `truncated`, `returned`, and — where the
operation supports paging — the `first`/`max` to send next; where it does not,
name the filter that would narrow it. Applies to the byte cap too.

**Blast radius:** changes the shape of every list response, so it lands first
and everything else is measured against it.

### A2. Byte cap absent entirely — FIX
`max_results` bounds rows, never bytes. `list_client_scopes` returns 15 988
bytes for 15 rows; one realm with real scopes returns megabytes and 500 rows is
no protection. 56 of 75 list operations have no paging at all, so a byte cap is
the only bound available for them.

### A3. `_err` returns a bare string — FIX
`{"success": false, "error": "..."}` gives a model no way to distinguish
"retry this" (503, timeout) from "never retry" (403, 404, bad params). Add a
stable `code`. Cheap, and it is what makes A4's retry safe to reason about.

---

## B. Latency — `app/services/keycloak_client.py`

### B1. `_ssl_context` rebuilt on every request — FIX
It is a `@property`: each call runs `ssl.create_default_context(cafile=...)`,
re-reading and re-parsing the CA bundle from disk. Per request, on every request.
Cache it, keyed on the settings that define it so tests that patch settings still
get a fresh one.
*Est. 1–3 ms/call; more with a large CA bundle.*

### B2. No connection reuse — FIX (largest latency win)
`urllib.request.urlopen` opens a new TCP+TLS connection per call. On loopback the
handshake is ~1–2 ms and hides in the noise (warm 4–7 ms); across a real network
to RHBK it is a full round-trip plus handshake, tens of ms, on *every* operation.
A pooled `http.client.HTTPSConnection` keyed by origin, or `urllib3`, recovers it.
*Est. 30–60% of wall-clock per call off-loopback. Must be measured, not assumed —
the loopback benchmark will understate it.*

### B3. `_token` mutated without a lock — FIX
`client` is a module-level singleton; `_fetch_token` writes `self._token` and
`self._token_expires_at` with no synchronisation. Under `streamable-http` with
concurrent requests two callers can refresh simultaneously — at best a duplicate
token fetch, at worst one thread reading a token while another has nulled it (the
401 and 403 paths both set `self._token = None`). A lock around refresh.

### B4. No retry on 5xx — FIX
401 retries once, and 403 retries once (stale-realm token). A 502/503/504 from a
load balancer in front of RHBK fails the whole tool call. One bounded retry with
a short backoff for idempotent GETs only.

### B5. `get_client` / `resolve_client_uuid` each re-list — FIX
Both call `list_clients` with a `clientId` filter to translate a clientId into a
UUID, and most write tools need that UUID first. A short TTL cache
(realm, clientId) → uuid removes a round-trip from the front of many flows.
*Est. one full call (~5 ms loopback, more remote) per dependent operation.*

---

## C. Protocol conformance

### C1. Zero ToolAnnotations on 58 tools — FIX
Omitted annotations default to `destructiveHint: true` and `openWorldHint: true`,
so a host treats `list_realms` as a potentially destructive tool reaching the open
internet. Set on every tool:
- 16 read/TF-read tools → `readOnlyHint: true`, `openWorldHint: false`
- 26 non-destructive writes → `destructive: false`; `idempotent: true` only for
  PUT-shaped updates, **false for every `create_*`** (a retry makes a duplicate
  or a 409)
- 16 destructive writes → `destructiveHint: true`, `idempotentHint: false`
- `propose_change`/`propose_deletion` → `openWorldHint: true` (they reach
  Bitbucket); `propose_deletion` destructive, since the PR it opens destroys.
*No token cost — annotations are small — but it is what stops a host prompting
for confirmation on a read.*

### C2. `outputSchema` is `{"type":"object","additionalProperties":true}` — FIX
Present on all 58 tools and worthless. Under 2025-11-25 a declared output schema
obliges `structuredContent` and clients SHOULD validate against it; ours permits
anything. Type the envelope: `{success: bool, data: …, error?: {code, message}}`.
*Cost: a modest increase in `tools/list` bytes, paid back by the client being able
to parse without guessing.*

### C3. No tags — FIX (enables D2)
FastMCP supports tags; nothing uses them. Tagging by namespace and by
read/write/destructive is the mechanism that lets a deployment serve a subset
without a code change.

---

## D. Context cost

### D1. `list_keycloak_operations` category dumps — FIX
Measured: `<index>` 119 tokens (fine), `roles` **896**, `clients` **1 063**,
`scope_mappings` **1 150**. The dump repeats every required and optional
parameter for every operation in the category. A model choosing an operation
needs the name and one line; it can ask for the parameters of the one it picked.
Fix: summary mode by default (name + description), full detail for a single
named operation.
*Est. −60 to −75% on category calls (~700 tokens saved per call).*

### D2. 42 write schemas ship the moment any gate opens — FIX
`values-writes-all` costs **8 813 tokens** of `tools/list` versus 2 154 closed.
But the runtime profile only needs `session`+`user` — 13 tools. Registration is
already per-namespace, so this is mostly already true; what is missing is
verifying the *token* consequence and tagging so a client can filter further.
Measured: runtime profile should be ≈3 500 tokens, not 8 813.

### D3. Catalog dispatch itself — OK
2 tools covering 148 operations versus 148 schemas (~40 000 tokens). Keep.

### D4. Full representations returned where brief would do — FIX
`list_realms` via `keycloak_read` returns 8 707 bytes for two realms — entire
realm representations including every timeout and flow binding. `list_clients`
10 095 bytes for 9. Default `briefRepresentation=true` on the 11 operations that
support it, and default a `max` on the 18 that support it.
*Est. −60 to −80% bytes on those operations.*

---

## E. Deployment

### E1. The Route has TLS and no authentication — ASK
`helm/keycloak-mcp-server/templates/route.yaml` terminates TLS at the edge and
routes straight to the service. There is no OAuth, no bearer check, no
`haproxy.router.openshift.io/ip_whitelist`. Anyone who can reach the hostname can
call every registered tool — today read-only, but the same Route serves the write
tools if a gate is ever opened.

MCP 2025-11-25 specifies OAuth 2.1 for HTTP transports. This is the single most
serious finding in the audit and it is a deployment decision, not a code fix:
options are an OAuth proxy/`oauth-proxy` sidecar, an ingress-level mTLS or IP
allowlist, or `route.enabled=false` with in-cluster access only.
**Recommendation: default `route.enabled` stays false and the chart documents
that exposing it requires an authenticating proxy in front.**

### E2. Helm gate-profile tests still hold — OK
`tests/e2e/test_gate_profile.py` runs the server configured exactly as
`values-writes-runtime.yaml` and asserts only `session`+`user` register, with 14
named configuration writes verified absent. Re-run after every change.

---

## Order of work

Per the plan, and dependency-ordered:

1. **B1–B4** `keycloak_client` (ssl cache, pooling, lock, retry) → re-baseline
2. **B5** uuid cache
3. **A1–A3** truncation contract, byte cap, error codes → re-baseline
4. **D4** brief/paging defaults
5. **C1, C3** annotations + tags
6. **C2** typed outputSchema
7. **D1** catalog summary trimming
8. **E1** raise with the user; docs-only until answered

---

## Closed after measurement

### B5. UUID cache — **DROP** (measurement contradicts the plan)
The plan called for caching `(realm, clientId) → uuid`, because `get_client` and
`resolve_client_uuid` each re-list clients and most write tools need the UUID
first.

Measured after connection pooling landed: that lookup costs **1.3 ms warm**,
down from 3.9 ms. Pooling already removed the handshake that made it expensive,
and what remains is a single round-trip on an open connection.

Against that saving sits a correctness risk that is not hypothetical here: this
server's own write tools create and delete clients, and `propose_change` →
merge → apply recreates them with new UUIDs. A cached UUID for a recreated
client is a 404 at best and a write against the wrong object at worst. The e2e
suite deletes and recreates clients in a single run.

**Verdict: not worth 1.3 ms.** Recorded rather than implemented, and raised with
the user as a measurement that contradicted the plan.
