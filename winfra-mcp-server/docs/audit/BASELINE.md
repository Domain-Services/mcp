# BASELINE — winfra-mcp-server audit

Measured 2026-07-27. Re-run with `./venv/bin/python scripts/audit/tool_inventory.py`.

## Catalogue cost (the fixed context tax)

Every tool definition is sent on every request, before any call happens.

| Configuration | Tools exposed | Catalogue tokens |
|---|---|---|
| **Write gate CLOSED (default / production)** | **96** | **12,359** |
| Write gate fully open (all 6 namespaces) | 143 | 20,997 |

Tokenizer: `chars/4` estimate — `tiktoken` is not installed, and the harness labels
the number as an estimate rather than quoting it as exact. Install `tiktoken` to
tighten it before publishing a percentage.

### Per namespace (gate closed)

| Namespace | Tools | Tokens | Avg |
|---|---|---|---|
| gpo | 27 | 3,203 | 118 |
| ad | 17 | 2,835 | 166 |
| dns | 17 | 1,660 | 97 |
| dhcp | 16 | 1,488 | 93 |
| endpoint | 6 | 1,380 | 230 |
| dfsr | 7 | 1,126 | 160 |
| dfsn | 5 | 593 | 118 |
| core | 1 | 74 | 74 |

### Most expensive definitions

| Tokens | Tool | desc | schema |
|---|---|---|---|
| 511 | `ad_search` | 279 | 229 |
| 350 | `endpoint_run` | 264 | 83 |
| 288 | `endpoint_triage` | 137 | 147 |
| 249 | `gpo_add_setting` | **10** | **235** |
| 245 | `dhcp_find_scope` | 109 | 132 |
| 239 | `dns_resolution_path` | 158 | 76 |
| 236 | `ad_list_computers` | 64 | 167 |

## Two premises in the goal that the measurement corrects

**1. "144 tools" is the open-gate number, not the shipped one.**
In the default read-only posture the client sees **96**, because gate-closed write
tools are never registered. The 143/144 figure only applies to a deployment that
has enabled every write namespace — which no current deployment does. So the
headline context tax is **12.4k tokens, not ~21k**. Consolidation work should be
prioritised against the 96, and any saving claimed against 144 would be overstated.

**2. "`-> dict` yields no real outputSchema" — schemas ARE present, they are just useless.**
All 96 tools report an `outputSchema`, so a naive check ("is it set?") passes. Every
one of them is:

```json
{"additionalProperties": true, "type": "object"}
```

That is structurally valid and semantically empty — it tells a client nothing about
`data` / `errors` / `total` / `truncated`. The finding stands, but the fix is
"replace a vacuous schema", not "add a missing one", and any tooling that audits
for *presence* will not catch it.

## Confirmed as stated in the goal

- **0/96 tools declare `ToolAnnotations`.** No `readOnlyHint`, no `destructiveHint`,
  no `idempotentHint`, no `openWorldHint`. A client cannot tell a read from a write
  except by name convention.
- **0/96 tools declare tags.** There is no way to serve a subset (`include_tags`),
  so every client gets all 96 whether it needs DNS or not.

## Lab DC

**Not reachable at baseline time**: the AWS SSO token expired
(`aws sts get-caller-identity` → `Token has expired and refresh failed`), so no
`bench_tool.py` numbers were taken. Response-size and latency baselines are
therefore **outstanding**, and per the change protocol no response-shaping or
pooling change may merge until they exist.

Known lab facts from prior sessions (to be re-confirmed on reconnect):

| Fact | Value |
|---|---|
| Instance | `i-018f4ca64486ab713` (il-central-1) |
| DC | `lab-dc1.ds.team`, single DC, Windows Server 2022 (10.0.20348) |
| Also hosts | DNS (6 zones, all Primary) and DHCP (1 scope, 0 bindings) |
| RSAT present | AD, GPMC, DHCP, DNS |
| RSAT **absent** | `RSAT-DFS-Mgmt-Con` → all 12 `dfsr_*`/`dfsn_*` tools are **UNVALIDATED** |
| Access path | SSM port-forward 5985 → NTLM (HTTP-only listener, no cert) |

Namespace testability on this DC: `ad`, `gpo`, `dns`, `dhcp`, `endpoint` are
exercisable; `dfsr`/`dfsn` are existence-check only.

## dfs namespace — CORRECTED, then partly validated (2026-07-27, live)

**The close below was wrong and is superseded by this section.** Once the lab was
reachable again, an existence-check on lab-DC1 showed the DFS split is not
all-or-nothing:

| | state on lab-DC1 | consequence |
|---|---|---|
| `DFSN` module (`Get-Dfsn*`, 4 cmdlets) | **PRESENT** | the 5 `dfsn_*` tools are **testable** and were exercised live |
| `DFSR` module (`Get-Dfsr*`, 6 cmdlets) | absent | the 7 `dfsr_*` tools stay **UNVALIDATED** |
| `RSAT-DFS-Mgmt-Con` feature | `Available` (not installed) | |

Prior sessions recorded "RSAT-DFS absent ⇒ all 12 dfs tools UNVALIDATED". That
conflated the two modules and was carried forward unchecked through the whole
audit, so five testable tools were written off. Re-check assumptions like this
against the host, not against notes.

**What the live run produced:**

- `dfsn_list_namespaces` — 986 ms cold / 873 ms warm, 135 bytes, 0 rows. The lab
  has no namespaces defined, so there are no rows to shape or project: these
  tools are validated as *reachable and correctly shaped*, not as *shaped against
  real data*. Creating a namespace would be a write, which the invariants forbid.
- `dfsr_health` degraded exactly as designed: `Unsupported`, naming
  RSAT-DFS-Mgmt-Con as the feature to install. The error taxonomy is confirmed
  live rather than by unit test.
- `dfsn_get_namespace` on a missing path exposed an executor-wide correctness
  bug — see LEDGER row 26.

**Lab inventory, re-confirmed live:** `aws ssm describe-instance-information`
returns exactly one managed instance, `i-018f4ca64486ab713` = `lab-DC1.ds.team`
(Windows Server 2022, Online). There is no second Windows host, so
`DFS_DEFAULT_SERVER` has nowhere else to point in this lab, and the `dfsr_*`
tools remain unvalidatable here without installing the feature on the DC.

## dfs namespace — superseded close (kept for the record)

The 12 `dfsr_*`/`dfsn_*` tools ship **UNVALIDATED**. Per the audit protocol they
received docstring and annotation changes only; no shaping, no projection, no
benchmark. This is a deliberate close, not an oversight.

**Why no alternative host was used.** DFS cmdlets come from RSAT-DFS-Mgmt-Con,
which normally sits on a file server rather than a DC, so the natural fix is to
point the tools at such a host — that capability now exists
(`DFS_DEFAULT_SERVER`, LEDGER row 24). Ruling out a candidate host in this lab
rests on prior-session evidence, **not re-confirmed at close time** because the
AWS SSO token expired and the SSM tunnel was down:

- SSM reported a single managed instance, `i-018f4ca64486ab713`.
- That instance is `lab-dc1.ds.team`, and the domain has one DC.
- `Get-WindowsFeature RSAT-DFS-Mgmt-Con` on it returned not-installed, and every
  `Get-Dfs*` cmdlet was absent.

So there is no second Windows host to redirect to, and installing the role on
the DC was declined. Both routes to live DFS evidence were therefore closed.

**Two commands overturn this**, in order — run them before trusting the above,
since the last item is the weakest link and none of it was re-verified:

```
aws ssm describe-instance-information          # any second Windows host?
DFS_DEFAULT_SERVER=<that host> ./venv/bin/python scripts/audit/bench_tool.py dfsn_list_namespaces
```

If a host turns up, the dfs namespace can be shaped and benchmarked normally with
no change to lab-DC1.

## Next measurements required

1. `tiktoken` installed, catalogue re-measured exactly.
2. `bench_tool.py` against the lab DC: cold/warm ms, response bytes, rows, for every
   read tool — the control set for any response-shaping change.
3. Fan-out tail behaviour with one dead DC (single-DC lab cannot show this).
