# Ledger — measured change log

Every row is a landed change with before/after numbers and the sweep tally at
the time it landed. **The contract: BAD stays 0 and `ok` never drops.**

Baseline in `BASELINE.md`; findings in `FINDINGS.md`.

Benchmarks are `scripts/audit/bench_op.py` (18 operations, warm = median of 7)
against Keycloak 26.6.4 on loopback. Loopback **understates** connection-reuse
gains, because the TLS handshake it removes is at its cheapest there.

---

## B1–B4 · keycloak_client — TLS context cache, connection pooling, refresh lock, 5xx retry

| Metric | Before | After | Delta |
|---|---|---|---|
| Bench total, warm | 91 ms | **29 ms** | **−68%** |
| Bench total, cold | 113 ms | **79 ms** | **−30%** |
| `list_admin_events` warm | 5.7 ms | 1.9 ms | −67% |
| `list_clients` warm | 5.6 ms | 1.8 ms | −68% |
| Response bytes / tokens | 71 781 / 17 951 | unchanged | 0% |
| Sweep tally | 135/1/2/10/**0** | 135/1/2/10/**0** | held |
| e2e | 132 + 73 + 7 | 132 + 73 + 7 | held |
| Unit tests | 157 | 167 | +10 |

**What changed**
- `_ssl_context` was a `@property`: it rebuilt the context and re-read/re-parsed
  the CA bundle **on every request**. Now built once and cached, keyed on
  `(verify_tls, ca_bundle)` so patching settings still yields a correct context.
- `urllib.request` opened a fresh TCP+TLS connection per call. Replaced with a
  pooled `http.client.HTTPSConnection` per origin. This is the bulk of the −68%.
- `_token` was mutated with no synchronisation on a module-level singleton shared
  by every concurrent streamable-http request. Refresh is now serialised under an
  `RLock` with a double-check, so eight concurrent callers cause one fetch.
- 502/503/504 now retry once, **reads only** — replaying a POST could create a
  second object. A dropped pooled connection also retries once, which is what
  makes pooling safe rather than merely faster.

**Risk accepted:** a pooled connection can be closed by the peer between calls,
surfacing as an exception on the *next* request. Covered by
`test_transport_error_is_retried_once_then_reported`; a persistent failure still
raises a clean `KeycloakError`.

**New tests:** ssl context built once / rebuilt on settings change; connection
pooled across 4 calls; connection dropped on `Connection: close`; transport error
retried once; persistent failure clean; 5xx retried for GET and **not** for POST;
8 threads cause 1 token fetch; non-HTTPS URL refused.

---

## A1–A3 · read envelope — truncation contract, byte cap, error codes

| Metric | Before | After | Delta |
|---|---|---|---|
| Truncation visible to caller | **no** | yes | correctness |
| Response byte bound | **none** | 60 kB (`MCP_MAX_RESPONSE_BYTES`) | new |
| Error carries a code | no | `error_code` + `retryable` | new |
| Untruncated response size | baseline | **unchanged** | 0% |
| Sweep tally | 135/1/2/10/**0** | 135/1/2/10/**0** | held |
| e2e | 132 + 73 + 7 | **138** + 73 + 7 | +6 |
| Unit tests | 167 | 177 | +10 |

**The bug this fixes.** `_cap()` sliced to `max_results` and returned a bare
list. Nothing marked it. A model asked "how many clients are in this realm?"
counted the rows it received and answered with the page size — a page reported
as the population, with no way to tell the difference.

**Contract now.** On truncation the envelope gains a `truncation` object:
`{truncated, reason: row_limit|byte_limit, returned, limit, next_params?, hint}`.
`next_params` is present only where the operation actually accepts `first`/`max`
— 19 of 75 list operations do — and the `hint` is honest about the rest, naming
`search` where it exists and saying plainly when neither is available. An
untruncated response carries **no** `truncation` key at all, so the common path
pays nothing.

**Byte cap.** Rows are a poor proxy for size: 15 client scopes are 16 kB. A
binary search keeps the largest prefix under the budget. A single oversized
object (a realm representation) is flagged rather than cut, because trimming it
would corrupt it.

**Error codes.** `error` stays a human-readable string — no caller breaks — and
`error_code` (`not_found`, `forbidden`, `conflict`, `unavailable`,
`invalid_params`, `unknown_operation`, `secret_blocked`, `writes_disabled`,
`not_implemented`) plus a derived `retryable` are added. `retryable` is a
property of the code, so the two cannot disagree.

**Verified live:** with `max_results=3`, `list_clients` on the seeded realm
returns 3 rows plus `next_params={"first":3,"max":3}`.

---

## C1 + C3 · all 58 tools — ToolAnnotations and tags

| Metric | Before | After | Delta |
|---|---|---|---|
| Tools with ToolAnnotations | **0/58** | 58/58 | — |
| Tools with tags | 0/58 | 58/58 | — |
| `tools/list` default profile | 2 346 tok | **2 702 tok** | **+15%** |
| `tools/list` writes-all | 8 813 + schema | 11 207 tok | +15% |
| Sweep tally | 135/1/2/10/**0** | 135/1/2/10/**0** | held |
| e2e | 138 + 73 + 7 | **142 + 81** + 7 | +12 |
| Unit tests | 177 | 183 | +6 |

**This one costs tokens and is still worth it.** Annotations add 356 tokens to
the default profile. Omitting them is not free either: the spec's defaults are
`destructiveHint: true` and `openWorldHint: true`, so a host was treating
`list_realms` as a potentially destructive tool reaching the open internet, and
prompting accordingly.

**Measurement basis corrected.** `tool_inventory.py` was counting only name +
description + inputSchema, so `outputSchema` (192 tok) was invisible and
annotations would have looked free. It now counts everything that travels in
`tools/list`. The "before" column above is on the corrected basis
(2 154 core + 192 outputSchema), not the 2 154 printed in `BASELINE.md`.

**Idempotency is per tool, not per verb.** It decides whether a client retries,
so a blanket answer would be wrong in both directions:
- `regenerate_client_secret` → **not** idempotent. Every call mints a different
  secret; a "retry" is a second rotation that breaks whatever picked up the first.
- `delete_user`, `logout_user_sessions`, `clear_user_brute_force` → idempotent.
  Repeating converges; a retry after a timeout is safe.
- every `create_*` → not idempotent. A retry duplicates or 409s.
- PUT-shaped updates and role-mapping adds → idempotent.

`IDEMPOTENT_TOOLS` holds the exceptions in one reviewable place, and a test
asserts every name in it is a real registered tool, so a typo cannot silently
mark a tool non-idempotent.

**openWorldHint:** false for everything touching Keycloak (one server, named in
config); true for `sync_terraform_repo`, `propose_change` and `propose_deletion`,
which reach a git remote and Bitbucket. `propose_deletion` is marked destructive
— it does not delete anything itself, but the PR it opens destroys on merge, and
that is what a host deciding whether to confirm needs to know.

**Tags:** `write`, `ns:<namespace>`, `destructive`, `read`, `terraform`,
`pull-request`, `keycloak` — the mechanism for serving a subset per deployment.

---

## D1 · `list_keycloak_operations` — summary listings

| Listing | Before | After | Delta |
|---|---|---|---|
| `category=roles` (38 ops) | 896 tok | **451 tok** | **−50%** |
| `category=clients` | 1 063 tok | **576 tok** | **−46%** |
| `category=scope_mappings` | 1 150 tok | **642 tok** | **−45%** |
| `<index>` (no filter) | 119 tok | 119 tok | 0% |
| single-operation search | — | 54 tok (full detail) | — |
| Sweep tally | 135/1/2/10/**0** | held | — |

A listing is for **choosing** an operation; it was repeating every required and
optional parameter of every operation in the category. Parameters are now
omitted unless `detail=true`, and included automatically when exactly one
operation matches — which is the case where the caller is about to use it. The
`category` field is dropped from rows when the query filtered by category, since
it then repeats the request on every row.

Less than the −60/−75% estimated in FINDINGS: descriptions dominate what is
left, and they are the part actually being read. A regression test asserts any
category listing stays under 700 tokens.

---

## D4 · read defaults — `briefRepresentation` and a server-side row bound

| Operation | Before | After | Delta |
|---|---|---|---|
| `list_realms` | 9 204 B | **271 B** | **−97%** |
| `list_identity_providers` | 431 B | **130 B** | **−70%** |
| `list_users` | 585 B | **409 B** | **−31%** |
| `list_groups`, `list_realm_roles` | 247 / 806 B | unchanged | 0% (small fixtures) |
| `list_clients` | 10 821 B | unchanged | endpoint has no brief |
| Sweep tally | 135/1/2/10/**0** | held | — |
| e2e | 142 + 81 + 7 | 142 + 81 + 7 | held |
| Unit tests | 183 | 191 | +8 |

Two defaults, each applied **only** where the endpoint declares support and the
caller has not chosen for itself:

- `briefRepresentation=true`. A full realm representation is 4.5 kB of timeouts
  and flow bindings; brief is 135 B and keeps `realm`, `displayName`, `enabled`
  — verified to retain every field the shortcut tools read. The response says
  `brief: true` and names `briefRepresentation=false`, so a model that needs a
  dropped field knows how to ask.
- `max = max_results + 1`. Bounds the work Keycloak does rather than fetching
  everything and discarding it here. The `+1` is a probe: getting it back is how
  we learn more rows exist.

**Bug caught while writing the test:** the probe `max` was leaking into the
paging hint, so a caller who asked for a page of 10 was told to request
`max=501` next. Hints are now built from the caller's parameters, never ours.

Also confirmed by a failing test of my own: `list_realms` does not accept `max`,
and the parameter validation rejected it — the guard works.

---

## C2 · typed `outputSchema` — a measurement that changed the plan

| Metric | Before | After | Delta |
|---|---|---|---|
| outputSchema tokens (default, 16 tools) | 192 | **864** | +672 |
| `tools/list` default profile | 2 702 | **3 469** | **+28%** |
| Sweep tally | 135/1/2/10/**0** | held | — |
| e2e | 142 + 81 + 7 | **146** + 81 + 7 | +4 |

The plan said to type the `{success, data}` envelope. Typing it *fully* —
enumerating the 13 error codes and every truncation field — measured at **156
tokens per tool: 2 496 on the default profile against 192, and ~7 400 with every
gate open**. That is close to doubling `tools/list`, paid on every conversation,
to describe fields a client can read reflectively from a single response.

**So the plan was trimmed, not followed.** The shipped schema names every field
and types the ones a client branches on (`success`, `error_code`, `retryable`),
and leaves the enumerations to the docs: 54 tokens per read tool, 46 per write.
That is +28% rather than +85%.

The full version is one constant away in `app/core/envelope.py` if a client
turns out to need the enums — **raised with the user rather than decided
unilaterally**, per the audit's stop-and-ask rule for a measurement that
contradicts the plan.

### Correction — this row was wrong when first written

Commit `43203a6` contained **only this ledger row**: `app/core/envelope.py` and
every `output_schema=` wiring were reverted from the working tree between the
measurement and `git add`, so the repo asserted a change it did not contain. A
concurrent process is committing in this repository (unrelated `winfra` commits
interleave with these), and it also reverted the matching e2e assertions before
they were staged.

Caught by restoring those assertions (`b87bbfb`), which then failed on the next
run with `KeyError: 'properties'` — every tool still carried the untyped schema.
Re-applied and verified in the **staged diff** rather than the working tree in
`79e0d31`.

Audit of the other five commits: `d8c56ac`, `5c89687`, `64b1351`, `d274f6b` and
`df262a2` all contain their code. The damage was isolated to C2.

**Process change:** stage, then assert the expected files are in
`git diff --cached --name-only`, then commit. A ledger row that cannot be
reproduced from the tree is worse than no row.

Previously the declared schema was `{"type":"object","additionalProperties":
true}` on all 58 tools: conformant, and worth nothing to a client.
