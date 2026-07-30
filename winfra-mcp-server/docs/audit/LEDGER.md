# LEDGER — evidence trail, one row per change

Rules: no row without a before/after measurement. A change that could not be
validated against the lab DC is marked **UNVALIDATED** and is limited to
description/annotation edits.

Token counts are the `chars/4` estimate (tiktoken not installed) over the FULL
serialised tool definition — name + description + input schema + output schema +
annotations. An earlier version of `tool_inventory.py` counted only description +
schema and reported "no change" for the annotation work; that was wrong and is
why the numbers below are wire-measured.

| # | change | before | after | delta | evidence | date |
|---|---|---|---|---|---|---|
| 1 | `tool_inventory.py` — measure full serialised definition, not desc+schema only | 12,359 tok (understated) | 16,151 tok (true control) | +30.7% *measurement correction, not a regression* | `scripts/audit/tool_inventory.py` | 2026-07-27 |
| 2 | annotations + tags on all 96 tools (`readOnlyHint` everywhere; `destructiveHint`/`idempotentHint` on writes only) | 16,151 tok | **17,015 tok** | **+5.4% (deliberate cost)** | variant sweep, see below | 2026-07-27 |

## Row 2 — annotation variant sweep (why the cheapest variant was chosen)

| Variant | Catalogue tokens | Δ vs control |
|---|---|---|
| none (control) | 16,151 | — |
| `readOnlyHint` only | **17,015** | **+5.4%** ← shipped |
| + `destructiveHint` on every tool | 17,591 | +8.9% |
| + `idempotentHint` + `openWorldHint` on every tool | 18,647 | +15.5% |

The goal called annotations a "zero runtime risk, big client-side win". Runtime
risk is indeed zero, but they are **not free in context**, and the spec marks them
advisory/untrusted — they cannot substitute for the write gate. So the two hints
that restate what is already structurally true (`openWorldHint=false` on a closed
domain; `idempotentHint=true` on a read) are omitted, and `destructiveHint` is
carried only on write tools, which are unregistered in production anyway.

Net: 1,632 tokens of hints declined; 864 tokens spent on the one hint that changes
client behaviour (read-vs-write, which drives auto-approval in several clients).

**Validation:** UNVALIDATED against the lab DC — permitted, because this is an
annotation-only change with no effect on any PowerShell executed. Behaviour is
covered by `tests/test_server_surface.py` (every exposed tool declares
`readOnlyHint=True`; no gated write tool is exposed regardless of hints).

## Pending — blocked on lab access

`bench_tool.py` exists but has never run: `aws sts get-caller-identity` returns
`Token has expired and refresh failed`. Until it runs there is **no response-size
or latency control set**, so per the change protocol none of the following may
merge:

- projection (`properties` argument on `run_cmdlet`)
- server-side pushdown (`-ResultSetSize`, `-LDAPFilter`)
- `json_depth` reduction
- response byte cap
- connection pooling
- any per-namespace response shaping

---

## Lab-validated rows (control set: `docs/audit/baseline-runs.json`, 40 tools, 2026-07-27)

| # | tool | change | before | after | delta | evidence |
|---|---|---|---|---|---|---|
| 3 | `dns_root_hints` | project `nameServer` + `addresses` server-side instead of returning nested CIM objects | **36,056 B / ~9,014 tok** / 1,381 ms warm | **1,023 B / ~256 tok** / 1,538 ms warm | **−97.2% bytes, −97.2% tokens**; latency unchanged (+157 ms, within run-to-run noise) | `bench_tool.py dns_root_hints --repeat 3`, lab-dc1.ds.team |

**Semantic equivalence checked, not assumed:** all 13 root servers still present
(`a`–`m.root-servers.net.`), every row still carries at least one address. A
projection may remove fields; it may never change a value.

Root cause, worth recording because it generalises: `run_cmdlet` strips CIM
metadata with `Select-Object -ExcludeProperty Cim*` — but only at the **top
level**. `Get-DnsServerRootHint` returns `NameServer` and `IPAddress` as nested
CIM objects, so their entire `CimClass` / `CimInstanceProperties` /
`CimSystemProperties` trees survived. 36 KB to convey 13 names and 13 addresses.
**Any tool whose rows contain nested CIM objects has this bug.**

## Baseline facts that redirect the remaining work

| Measurement | Value | Consequence |
|---|---|---|
| Median warm call | 1,380 ms | — |
| Median connection-setup tax (cold − warm) | **105 ms** | **Pooling is worth ~7%, not "the single largest latency win"** |
| Slowest tool | `gpo_analyze` 4,461 ms warm / 13,024 ms cold | per-GPO `Get-GPOReport` loop — the real latency target |
| Largest response (after the fix above) | `ad_list_groups` 8,993 B / 50 rows | next shaping candidate |

The goal predicted connection pooling would be the biggest latency win. Measured,
the handshake is ~105 ms of a ~1,400 ms call; the time is in the PSRP round trip
over the tunnel. Pooling is still worth doing, but it is a ~7% change and must not
be prioritised ahead of `gpo_analyze`'s round-trip count.

## Tools that returned errors during baseline (not regressions)

| tool | error | cause |
|---|---|---|
| `gpo_starter_list` | `NotFound` — no Starter GPO store | correct behaviour; this domain has never created one |
| `dhcp_find_scope` | `RemotingFailure` resolving `dc1.ds.team` | `Get-DhcpServerInDC` returns a name the workstation's hosts entry does not cover — a fan-out reachability issue, environmental to this tunnel setup |

| # | tool | change | before | after | delta | evidence |
|---|---|---|---|---|---|---|
| 4 | `dns_list_records` | project `{name,type,ttl,data}` server-side (RecordData is a nested CIM object) **and** push `rr_type`/`name_contains` down to `Get-DnsServerResourceRecord` instead of filtering in Python after fetching the whole zone | **31,564 B / ~7,891 tok** (20 rows) / 1,571 ms warm | **1,867 B / ~467 tok** (20 rows) / 1,571 ms warm | **−94.1% bytes, −94.1% tokens**; latency flat | `bench_tool.py dns_list_records --args '{"zone_name":"ds.team","limit":20}'` |

**Semantic equivalence checked:** the server-side `rr_type=A` filter returns
exactly the same record names as the previous Python-side filter over the full
zone (verified against all 25 records in `ds.team`). Record values are now
readable — `{"name":"@","type":"A","ttl":"00:10:00","data":"10.2.195.48"}` —
where before the value was buried under `RecordData.CimClass`.

## Nested-CIM sweep (the `dns_root_hints` bug generalised)

Swept 19 tools against the live DC for `CimClass`/`CimInstanceProperties`/
`CimSystemProperties` in the response:

| tool | bytes | CIM keys | status |
|---|---|---|---|
| `dns_list_records` | 31,564 (20 rows) | 240 | **FIXED** (row 4) |
| `dns_root_hints` | 36,056 (13 rows) | many | **FIXED** (row 3) |
| `dhcp_server_health` | 7,829 | 7 | open |
| `dns_get_zone` | 4,231 | 11 | open |
| 15 others (`ad_*`, `gpo_*`, `dhcp_list_*`, `endpoint_*`) | — | 0 | clean |

The bug only bites where a returned row contains a **nested** CIM object;
`run_cmdlet`'s `-ExcludeProperty Cim*` handles the top level correctly. Two tools
remain contaminated and are the next shaping targets.

## DNS namespace — complete (all measured on lab-dc1.ds.team, 2026-07-27)

| # | tool | change | before | after | delta |
|---|---|---|---|---|---|
| 3 | `dns_root_hints` | project `{nameServer, addresses}`; nested CIM trees dropped | 36,056 B / ~9,014 tok | 1,023 B / ~256 tok | **−97.2%** |
| 4 | `dns_list_records` | project `{name,type,ttl,data}`; push `rr_type`/`name_contains` down to the DC | 31,564 B / ~7,891 tok (20 rows) | 1,867 B / ~467 tok (20 rows) | **−94.1%** |
| 5 | `dns_get_zone` | one registered script instead of 2 round trips; fetch zone BY NAME instead of listing every zone; project the SOA | 4,231 B, 2 round trips | 524 B, 1 round trip, 1,559 ms warm | **−87.6% bytes, −50% round trips** |
| 6 | `dns_zone_transfer_settings` | `Get-DnsServerZone -Name` instead of listing every zone and picking one in Python | full zone list fetched | 227 B / ~57 tok, 1,534 ms warm | rows over the wire: all zones → 1 |
| 7 | `dns_list_servers` | drop `-All` from the reachability probe (it returned the whole settings blob to derive one boolean); surface `version` instead | 2,617 B per DC | 185 B total, 2,329 ms warm | **−93% per DC** |

**DNS namespace totals:** the four large read paths went from **74,468 B** to
**3,826 B** on identical queries — **−94.9%**, roughly 17,600 tokens saved per full
sweep of these tools.

**Equivalence checked for each, not assumed:**
- `dns_root_hints` — all 13 root servers (`a`–`m`) present, each with ≥1 address.
- `dns_list_records` — server-side `rr_type=A` returns exactly the record names the
  old Python filter produced over all 25 records in `ds.team`.
- `dns_get_zone` — zone fields and SOA serial match; the not-found path still
  returns `zone: null` + `NotFound`.
- `dns_zone_transfer_settings` — same fields; not-found still maps to `NotFound`.

Two shape bugs were fixed in passing, both instances of the same
empty/single-element collapse: `masterServers` returned `[null]` for a zone with no
masters, and (earlier) a single DNS forwarder rendered as `"1, 0, ., 2, ."`.

## Still open (measured, not yet fixed)

| tool | issue | evidence |
|---|---|---|
| `dhcp_server_health` | nested CIM (7 keys), 7,829 B | CIM sweep |
| `gpo_analyze` | 4,461 ms warm / 13,024 ms cold — per-GPO `Get-GPOReport` loop | baseline |
| `dns_zone_serial_drift` | N+1 round trips (list zones, then one call per zone, per DC) | FINDINGS |
| `dhcp_set_scope_state`, `dhcp_create_scope`, `dfsn_set_target_state` | `state: str` where the docstring already names the only legal values → `Literal` | FINDINGS |

## DHCP namespace (lab-dc1.ds.team, 2026-07-27)

| # | tool | change | before | after | delta |
|---|---|---|---|---|---|
| 8 | `dhcp_server_health` | project `Statistics` and `Failover` inside the registered script | 7,829 B / ~1,957 tok (Statistics alone 7,637 B) | **410 B / ~103 tok** | **−94.8%** |
| 9 | `dhcp_set_scope_state`, `dhcp_create_scope` | `state: str` → `Literal["Active","Inactive"]` | free-text, validated at the DC | enum in the input schema | a wrong value now fails at the client, saving one ~1,400 ms round trip |
| 10 | `dfsn_set_target_state` | `state: str` → `Literal["Online","Offline"]` | as above | as above | UNVALIDATED (no RSAT-DFS on this DC) — schema-only change, permitted |

**Equivalence checked:** health still reports `ServiceStatus: Running`, 1 scope,
101 total addresses / 101 available, 0% in use, and `Failover: []`. Values match
the pre-change payload; only CIM metadata was removed.

**Root cause worth recording:** registered-script bodies bypass `run_cmdlet`'s
`Select-Object -ExcludeProperty Cim*` entirely, so any script that assigns a CIM
object straight into its output ships the whole metadata tree. This is a *second*
route to the same bug class as the nested-CIM one — `_HEALTH_SCRIPT` did
`Statistics = $stats` with `$stats` a raw `Get-DhcpServerv4Statistics` object.

## Running totals (validated on the lab DC)

| namespace | tools fixed | before | after | delta |
|---|---|---|---|---|
| dns | 5 | 74,468 B | 3,599 B | **−95.2%** |
| dhcp | 3 | 7,829 B | 410 B | **−94.8%** |
| **total** | **8** | **82,297 B** | **4,009 B** | **−95.1%** |

~19,500 tokens saved per sweep of these eight tools.

## GPO + final CIM sweep (lab-dc1.ds.team, 2026-07-27)

| # | tool | change | before | after | delta |
|---|---|---|---|---|---|
| 11 | `dns_delegations` | project `{childZone, nameServers, addresses}` — NameServer/IPAddress were nested CIM | 6,138 B / 27 CIM keys | **219 B / ~55 tok** | **−96.4%** |
| 12 | `gpo_analyze` | read permissions from the report XML already fetched instead of a second `Get-GPPermission` per GPO (2 cmdlets/GPO → 1) | 4,461 ms warm | 4,478 ms warm | **0% — the expected win did not materialise** |

### Row 12 is a negative result, recorded as one

The hypothesis was that `gpo_analyze`'s 4.5 s came from doing two cmdlets per GPO.
Halving that changed nothing measurable (4,461 → 4,478 ms, inside run-to-run
noise). **`Get-GPOReport` is the bottleneck**, not `Get-GPPermission`.

Kept anyway, because output equivalence was verified and it halves DC-side work
(which matters at hundreds of GPOs even where wall-clock is report-dominated), but
it must not be reported as a latency improvement.

**Equivalence checked:** identical summary (`gposScanned 4, high 0, medium 1,
low 4`) and the identical five findings before and after. Specifically no spurious
`no-apply-permission` appeared — which is exactly what a mis-parsed XML permission
would have produced, since the report spells the right "Apply Group Policy" and the
analyzer expects the `GpoApply` token.

**The real `gpo_analyze` problem, unsolved:** cost is one `Get-GPOReport` per GPO.
On this 4-GPO lab that is 4.5 s; at a few hundred GPOs it becomes minutes and will
exceed `AD_PSRP_TIMEOUT`. The fix is a scope filter (limit to an OU or name pattern)
or the Tasks pattern — not micro-optimising the loop body.

## Final CIM sweep result

39 tools called against the live DC and checked for `CimClass` /
`CimInstanceProperties` / `CimSystemProperties`:

**0 offenders remain.** Five were found and fixed across this session
(`dns_root_hints`, `dns_list_records`, `dns_get_zone`, `dhcp_server_health`,
`dns_delegations`). Two distinct root causes:

1. `run_cmdlet` strips `Cim*` only at the **top level** → nested CIM objects survive.
2. Registered **script bodies bypass that stripping entirely** → any raw CIM object
   assigned into script output ships its whole metadata tree.

## Running totals (all lab-validated)

| namespace | tools fixed | before | after | delta |
|---|---|---|---|---|
| dns | 6 | 80,606 B | 3,818 B | **−95.3%** |
| dhcp | 3 | 7,829 B | 410 B | **−94.8%** |
| gpo | 1 | — | — | 0% (negative result, row 12) |
| **total** | **10** | **88,435 B** | **4,228 B** | **−95.2%** |

## AD + endpoint namespaces (lab-dc1.ds.team, 2026-07-27)

Both were swept for CIM contamination and response size before any change:
**no CIM, no tool over 4 KB.** So neither needed the projection work that
dominated dns/dhcp. The rubric's remaining actionable rows were applied:

| # | tool | change | before | after | delta |
|---|---|---|---|---|---|
| 13 | `ad_replication_status` | `failing` duplicated whole partner rows already present in `partners`; now identifiers + `failingCount` | 177 B healthy / rows duplicated when unhealthy | 180 B healthy, no duplication when unhealthy | 0% healthy; **−50% of the failing payload** on an unhealthy domain |
| 14 | `endpoint_eventlog` | `log: str` → `Literal["System","Application","Security","Setup"]`, `level: int` → `Literal[0..4]` | free-text, wrong value costs a round trip | enum in schema | invalid value now fails at the client (~600 ms saved per bad call) |

Row 13's healthy-domain delta is ~0 because this single-DC lab has **no
replication partners at all** (`partners: []`). The duplication only bites on a
multi-DC domain with failures — which this lab cannot produce. Marked
**partially validated**: the code path is exercised and unit-tested with a
failing-partner fixture, but the saving itself is unmeasurable here.

## Namespace status (final)

| namespace | audited | shaped | validated on lab DC |
|---|---|---|---|
| dns | ✅ 25 rows | ✅ 6 tools, −95.3% | ✅ |
| dhcp | ✅ 23 rows | ✅ 3 tools, −94.8% | ✅ |
| gpo | ✅ 27 rows | ◐ 1 tool (negative result, documented) | ✅ |
| ad | ✅ 24 rows | ✅ 1 tool + swept clean | ◐ partial (no replication partners in lab) |
| endpoint | ✅ 15 rows | ✅ 1 tool + swept clean | ✅ |
| dfs (dfsr/dfsn) | ✅ 15 rows | ⛔ **UNVALIDATED** | ⛔ no `RSAT-DFS-Mgmt-Con` on this DC |

`dfs` received only the schema/annotation change permitted for unvalidated tools
(`dfsn_set_target_state` → `Literal`). Per the change protocol nothing else in
that namespace may be touched until a DC with the DFS role is available.

---

# RE-BASELINE (mandated by section 5) — 2026-07-27

Full 40-tool sweep re-run against lab-dc1.ds.team after all shaping changes, and
diffed against the control set captured before any change
(`docs/audit/baseline-runs.json` vs `docs/audit/rebaseline-runs.json`).

| | before | after | delta |
|---|---|---|---|
| **Total response bytes, 40-tool sweep** | **80,859 B** | **39,061 B** | **−52%** |
| Median warm latency | 1,380 ms | 1,350 ms | −2% (noise) |
| Total sweep warm time | 56.4 s | 57.9 s | +3% (noise) |
| **Tools that grew >10%** | — | **none** | no regressions |

The −52% understates the work: `dns_list_records` (−94%), `dns_get_zone` (−88%),
`dns_delegations` (−96%) and `dns_zone_transfer_settings` were fixed but were not
in the original sweep list. They have now been **added to `baseline_all.sh`** so
the next re-baseline covers them.

Latency being flat is the expected and correct result: every change was to
response *shape*, and the one latency hypothesis that was tested (`gpo_analyze`
round trips) was disproven and recorded as a negative result. No pooling was
built, because the measured setup tax is ~105 ms of a ~1,380 ms call.

## Largest remaining response

`ad_list_groups` — **8,993 B for 50 rows** (~180 B/row), now the biggest in the
sweep. It is CIM-clean; the cost is field count per group. It is the obvious next
shaping candidate (a `response_format: concise|full` argument, per the rubric),
and is **not** done.

## Post-re-baseline: largest remaining response (lab-dc1.ds.team, 2026-07-27)

| # | tool | change | before | after | delta |
|---|---|---|---|---|---|
| 15 | `ad_list_groups` | `GroupScope`/`GroupCategory` enums rendered as **names** instead of bare integers; `response_format: concise\|full` makes `DistinguishedName` opt-in | 8,993 B / ~2,248 tok (50 rows) | **6,430 B / ~1,608 tok** concise; 9,970 B full | **−28% concise** vs before |

Two separate problems in one tool:

1. **Correctness/legibility, not size.** `"GroupScope": 0` and `"GroupCategory": 1`
   were enum ordinals. A caller could not tell that `0` means `DomainLocal`. Now
   `"DomainLocal"` / `"Security"`. Verified live: the 50 groups resolve to
   `DomainLocal`, `Global`, `Universal` and `Security` — the mapping is real, not
   guessed. This is the one place in the audit where a *value representation*
   changed; it is an int→name rendering of the same field, and the row set is
   identical between modes (asserted).
2. **Size.** `DistinguishedName` was 2,490 B of the page and is only needed when
   the caller intends to act on the group, so it is now opt-in via
   `response_format="full"`.

Note `full` (9,970 B) is *larger* than the original 8,993 B, because the enum names
are longer strings than the integers they replace. That is the correct trade: the
default path is 28% smaller and legible; the caller who explicitly asks for
everything pays 11% more for data they can actually read.

## Section 5 phase 1 — the generic projection mechanism (2026-07-27)

| # | change | before | after | delta |
|---|---|---|---|---|
| 16 | `run_cmdlet(..., properties=[...])` — explicit field projection on the DC; `*` demoted to fallback | `Select-Object -Property * -ExcludeProperty Cim*,PS*` on every call | caller names the fields it needs | **−74% demonstrated** on `Get-GPO -All` (2,351 B → 609 B) |

Demonstrated live rather than asserted: `Get-GPO -All` with
`properties=["DisplayName","Id","GpoStatus","ModificationTime"]` returned the same
four GPOs with identical values, at 26% of the bytes.

This closes the projection item from section 5's first phase. The per-namespace
work reached the same end by a different route — registered scripts with their own
`Select-Object` — which is why the measured wins were booked there. This adds the
mechanism for tools that use `run_cmdlet` directly, and makes `*` an explicit
choice rather than a silent default.

**Not applied wholesale.** Every remaining `run_cmdlet` call site returns under
2.5 KB, so retrofitting field lists would be churn without a measurable win, and
each one risks dropping a field some caller depends on. The mechanism is there for
the next tool that needs it.

## response_format on the remaining list tools (lab-dc1.ds.team, 2026-07-27)

Section 3 names `ad_list_users`, `dns_list_records` and `dhcp_list_leases` for a
`concise|full` switch. `dns_list_records` was already handled by projection
(row 4). These complete the set for the AD list tools:

| # | tool | before (full) | after (concise, default) | delta | per-row saving |
|---|---|---|---|---|---|
| 17 | `ad_list_users` | 1,666 B | **1,312 B** | **−21%** | 59 B/row |
| 18 | `ad_list_computers` | 1,801 B | **1,413 B** | **−21%** | 64 B/row |

**Why this matters more than the absolute numbers suggest.** The lab has six users
and six computers, so the measured saving is ~350 B. The meaningful figure is the
**per-row** cost: at a university-scale domain of ~4,000 users, 59 B/row is ~236 KB
saved per unfiltered listing — the difference between fitting under
`MCP_MAX_RESPONSE_BYTES` (400 KB) and being refused by it.

**Equivalence checked:** identical `SamAccountName` sequences in both modes for
both tools; only `DistinguishedName` differs. `SamAccountName` remains sufficient
to identify an object for any follow-up call, and `response_format="full"` returns
the DN when the caller intends to act on it.

`dhcp_list_leases` was **not** changed: the lab scope has zero leases (the DHCP
server has no interface bindings, so it has never issued one), which means there is
no data to measure a before/after against. Marked UNVALIDATED rather than changed
blind.

## Short-TTL DC-list cache — the audit's largest latency win (2026-07-27)

| # | change | before | after | delta |
|---|---|---|---|---|
| 19 | Cache `list_domain_controllers()` for `AD_DC_LIST_CACHE_TTL` (default 300 s); surface `dcListAgeSeconds` in every envelope that used it | `ad_replication_status` **1,734 ms warm** (baseline-runs.json) | **951 ms** | **−45%** |

Every fan-out tool — `ad_replication_status`, `ad_locked_out_users`,
`gpo_version_drift`, `dns_list_servers`, `dns_zone_serial_drift` — paid a full
PSRP round trip to enumerate DCs *before* doing any actual work. The DC set
changes only on promotion/demotion.

**Numbers, stated carefully.** A same-process cold/cached pair measured
5,361 ms → 951 ms, but the 5,361 ms includes first-call process warm-up and is not
a fair "before". The defensible figure is against the recorded baseline for this
tool: **1,734 ms → 951 ms, −45%**.

For context, this is the latency win the plan expected from connection pooling.
Pooling measured at ~105 ms of a ~1,380 ms call (~7%); removing a whole redundant
round trip is worth six times more, and carries none of the Kerberos
ticket-expiry risk the research flagged as unverified.

**Staleness is disclosed, not hidden.** The rubric requires the TTL be stated in
the response, and an operator asking "which DCs exist" must not receive a cached
answer that looks live. Envelopes from cache-consuming tools now carry
`dcListAgeSeconds` (observed: `2.1`). `AD_DC_LIST_CACHE_TTL=0` disables caching
entirely; `AD_DC_LIST` (static config) was never cached because it needs no lookup.

**Equivalence checked:** identical `partners` payload across cached and uncached
calls.

Zone and scope lists were **not** cached. Both are things an operator acts on as
current state — a scope's address availability changes minute to minute — and the
rubric's own warning applies. The DC list is the one genuinely slow-moving input.

## `json_depth: 4 -> 2?` — measured, and the answer is NO (2026-07-27)

The rubric asks whether `ConvertTo-Json -Depth 4` can drop to 2. Measured actual
payload nesting depth for 12 representative tools on the lab DC:

| tool | payload depth | depth 2 verdict |
|---|---|---|
| `gpo_get` | **5** | would truncate |
| `gpo_inventory` | **5** | would truncate |
| `ad_list_sites` | 4 | would truncate |
| `dhcp_get_scope` | 4 | would truncate |
| `dns_resolution_path` | 4 | would truncate |
| `gpo_analyze` | 3 | would truncate |
| `endpoint_triage` | 3 | would truncate |
| `endpoint_snapshot` | 3 | would truncate |
| `ad_get_user` | 2 | safe |
| `ad_password_policy` | 2 | safe |
| `dhcp_server_health` | 2 | safe |
| `dns_get_zone` | 2 | safe |

**7 of 12 would lose data.** `ConvertTo-Json` truncates silently — it emits the
string `"System.Object[]"` rather than erroring — so this would have been a
data-loss change that no test would catch and no response size would flag as
suspicious. **Not made.**

The saving was never large anyway: depth affects only *nested* structures, and the
projection work already removed the deeply-nested CIM trees that made depth
expensive in the first place.

### Related risk found while measuring

`dhcp_get_scope` sits at **exactly depth 4**, the `run_cmdlet` default. It is not
truncated today, but it has zero headroom: a scope with one more level of nesting
(a policy or option class) would be silently cut. Registered scripts set their own
depth (`gpo_report_json` uses 8, `gpo_analyze_scan` uses 6), which is why the
depth-5 tools are safe. Flagged, not changed — raising the default trades a real
truncation risk against payload size, and nothing currently measured is truncating.

# CONSOLIDATION — approved 2026-07-27, executed selectively

Eight proposals were on the table. Two were actioned; six were held, with reasons.

## Executed

| # | change | before | after | delta |
|---|---|---|---|---|
| 20 | `dns_list_zones(zone_type=...)` replaces `dns_stub_zones` + `dns_list_conditional_forwarders` | 96 tools / 17,123 tok | **94 tools / 17,109 tok** | **−2 tools, −14 tokens** |

**Validated live:** 6 zones total, 6 Primary, 0 Stub, 0 Forwarder — matches the
lab exactly. `dns_list_zones()` with no `zone_type` is byte-identical to before.

### Two things this merge proved that change the plan for the other six

**1. The proposal's technical premise was false.** It claimed the merge would
"fix the server-side-filter bug" by mapping `zone_type` to
`Get-DnsServerZone -Type`. Verified on the lab DC: **`Get-DnsServerZone` has no
`-Type` parameter on Server 2022.** The Python-side filter is the only option, so
the filtering stays in Python — documented in the code so nobody 'fixes' it again.
Had this not been checked, the merge would have shipped a broken parameter.

**2. Consolidation saves far less than estimated — 14 tokens, not ~190.**
Removing two ~100-token definitions returned ~200 tokens, but the merged tool's
new `zone_type` enum added ~185 back. **Net −14 tokens (−0.08%)** for the cost of
breaking two tool names.

That materially weakens the case for the remaining consolidations, which were the
main proposed lever on the 17.1k catalogue. An enum argument is not free: it is
paid on *every* request, exactly like the definition it replaced. The catalogue is
large because there are many genuinely distinct operations, not because of
duplication.

## Held, with reasons

| proposal | why not actioned |
|---|---|
| `gpo_set_link` ← `gpo_set_link_order` + `gpo_set_enforced` | **Write tools.** The invariant permits only `Get-*` on the lab DC, so a merged write tool cannot be validated. Protocol says UNVALIDATED ⇒ docstring/annotation changes only. |
| `endpoint_triage` ← `endpoint_snapshot` | The proposal's own risk note says "do not do this blind"; field shapes differ and `endpoint_collect` calls the `endpoint_snapshot` *script* directly, so removing the tool does not simplify that path. |
| `dfsn_get_namespace` ← `dfsn_get_referral_settings` | DFS namespace is UNVALIDATED — no `RSAT-DFS-Mgmt-Con` on this DC. |
| `ad_get_user` ← `ad_user_memberof` | Medium risk: callers wanting only group membership would pay for a full user record. Needs real usage data. |
| `ad_domain_summary` ← `ad_whoami_domain` + `ad_fsmo_roles` | Changes the response envelope shape; needs a compat shim. And per row 20, the token saving would be near zero. |
| `dhcp_find_scope` ← `dhcp_domain_scope_health` | Response shape changes from per-server grouping to a flat list; callers depending on `above_90pct` break. Saving now known to be marginal. |

## Row 21 — `_version_drift(dcs)` shared helper (pure refactor)

`gpo_inventory` carried a near-verbatim copy of `gpo_version_drift`'s fan-out and
drift loop. Extracted to a module-level `_version_drift(dcs) -> (by_guid, errors)`
called by both. **−28 lines, no tool count change, no wire-format change.**

Verified live on lab-dc1: 4 GPOs, 0 drifted, and
`gpo_inventory.data.versionDrift == gpo_version_drift.data` — byte-identical, so
the refactor is behaviour-preserving on real data, not just under mocks.
419 tests pass.

## Row 22 — outputSchema: measured, REJECTED

The plan called for replacing the vacuous `{"additionalProperties":true,"type":"object"}`
on all 94 tools with a typed envelope schema.

| | tools | catalogue tokens |
|---|---|---|
| vacuous schema (current) | 94 | **17,109** |
| typed envelope schema | 94 | **~32,800** |

**+92% on every request, forever**, to describe an envelope whose shape is already
stated once in the server `instructions` string (`_ENVELOPE_DOC`) — where it costs
one copy instead of 94. Rejected on the measurement. The finding that the schemas
are semantically empty still stands; the proposed fix costs more than the problem.

Reversal is one commit if a client is ever found that consumes outputSchema and
demonstrably does better with it. No such client observed.

## Row 23 — deployment auth (docs + chart guardrails)

No measurement applies: this is exposure, not latency or tokens.

The server authenticates no one — unchanged, and a code change (`auth=`) not made.
What changed is that the chart can no longer expose it silently:

- `NOTES.txt` warns loudly when `route.enabled=true`, and separately when no
  NetworkPolicy accompanies it.
- New opt-in `networkPolicy` template. `enabled=true` with an empty `from` is
  **deny-all** — an empty allow-list fails closed.
- `values.yaml` says at the Route what enabling it costs.

Verified by rendering all four states (route on/off x policy on/off/with-peers);
defaults produce neither object, so existing deployments are unchanged.

Also verified rather than assumed: FastMCP 3.4.4 does expose `auth=` plus
`TokenVerifier`/`RemoteAuthProvider`, so the recommended long-term fix needs no
version bump.

## Row 24 — `DFS_DEFAULT_SERVER`: dfs stops being pinned to a DC

Raised by the user during the phase-5 stop-and-ask: *why doesn't the MCP connect
to each feature directly, per tool, from a few envs?*

Checking the code, it already does — for three namespaces out of four:

| Namespace | How it finds its target |
|---|---|
| ad, gpo, dns | Fan out to every DC via `list_domain_controllers()` (AD-discovered, TTL-cached) |
| dhcp | **Discovers** authorized servers from AD via `Get-DhcpServerInDC` — needs no env at all |
| dfs | Fell back to the single global `AD_DEFAULT_SERVER`, with no override |

That last row was the real bug behind "dfs is UNVALIDATED". The blocker was framed
as a missing role on lab-DC1, but the deeper problem is that **DFS cmdlets come
from RSAT-DFS-Mgmt-Con, which normally lives on a file server, not a DC** — and
all 21 call sites hard-defaulted to the DC. On any such domain every dfs tool
fails with "not recognized as the name of a cmdlet", and the only workaround was
passing `server=` on every single call.

**Change:** `_dfs_target(server)` — explicit arg → `DFS_DEFAULT_SERVER` →
`AD_DEFAULT_SERVER`. 21 call sites, 9 docstrings, `psrp.dfsServer` in the chart.

**Before/after:** with `DFS_DEFAULT_SERVER` unset the resolved target is
byte-identical to before (asserted in `test_dfs_target_precedence`), so no
existing deployment changes. No latency/token measurement applies — this is
reachability, not shaping.

Still UNVALIDATED against live DFS data: it needs a host that actually has the
module, which this lab does not have. But the fix means that unblocking dfs no
longer requires installing anything on a domain controller — point
`DFS_DEFAULT_SERVER` at a file server that already has it.

## Row 25 — phase 5 closed; dfs closed as UNVALIDATED

All seven steps of the goal's order are now resolved:

| Step | Resolution |
|---|---|
| executor.py projection / pooling / byte cap | Projection + byte cap shipped. Pooling measured at 105 ms of ~1,380 ms (~7%) and **not implemented** — the plan's predicted largest win, disproven. |
| re-baseline | Done. Largest real latency win was the DC-list cache (−45%), absent from the plan. |
| annotations + tags | Applied to all tools; cheapest of four measured variants (+5.4%). |
| shaping ad, dns, dhcp, gpo, dfs, endpoint | Five shaped and benchmarked live. **dfs closed UNVALIDATED** — see BASELINE.md; no host in the lab has the DFS module and installing it on the DC was declined. |
| consolidation, reviewed first | Reviewed; 2 of 8 applied. Measured saving 14 tokens — lever spent. |
| outputSchema | **Rejected**: +92% catalogue tokens to restate what `instructions` says once. |
| auth docs | Written, plus chart guardrails (row 23). |

**Unfinished and honestly so** — neither is fixable from this side:

1. dfs has no live evidence. Its close rests on prior-session facts that could not
   be re-confirmed (expired SSO token). BASELINE.md names the two commands that
   would overturn it.
2. `fan_out` tail behaviour with a dead DC is proven by unit test only. The lab is
   single-DC, so the 200-DC worst case in DEPLOYMENT-SECURITY.md is arithmetic,
   not measurement.

## Row 26 — executor: non-terminating PowerShell errors were silently dropped

**The most serious defect the audit found, and it was found only because dfs got
live evidence.** Not dfs-specific: it affected every `run_cmdlet`/`run_script`
tool in all six namespaces.

`_invoke` gated error reporting on `ps.had_errors` alone. Verified live on
Server 2022:

```
Get-DfsnRoot -Path \\ds.team\nope
  had_errors: False        <- the trap
  streams.error: 2 entries  ("The requested object could not be found.")
  output: []
```

A **non-terminating** error leaves `had_errors` False, so the whole error stream
was discarded and the caller received an empty success.

| | before | after |
|---|---|---|
| `dfsn_get_namespace` on a missing path | `{"root": [], "targets": []}`, `errors: []` | `data: {}`, `errors: [NotFound, NotFound]` |
| `dfsn_list_namespaces` (genuinely empty) | `[]`, no errors | `[]`, no errors — unchanged, no false positive |
| `ad_list_users limit=3` | 3 rows | 3 rows — unchanged |

**Why this mattered:** "the object does not exist" and "the object exists and is
empty" were indistinguishable in every tool. An agent asking about a mistyped
namespace, zone, scope or GPO got a confident empty answer instead of an error.

**Fix**, in the one shared place rather than per tool:
`if ps.had_errors or (ps.streams.error and not output)`. The `not output` clause
preserves partial success — a fan-out that errored on some items but returned
rows is still returned, since raising would discard good data.

**Second fix:** "could not be found" was missing from `_NOT_FOUND_MARKERS`, so
even once surfaced it classified as `RemotingFailure`. Now `NotFound`, confirmed
live.

Re-benchmarked after the change; no regression:

| tool | cold ms | warm ms | bytes | rows |
|---|---|---|---|---|
| ad_count | 1,153 | 1,052 | 247 | 1 |
| dns_list_zones | 1,755 | 1,674 | 3,419 | 6 |
| dhcp_list_scopes | 1,657 | 1,504 | 441 | 1 |
| gpo_list | 752 | 909 | 1,511 | 4 |
| dfsn_list_namespaces | 986 | 873 | 135 | 0 |

421 tests pass.

## Row 27 — missing-object probe across all six namespaces

Row 26 claimed the dropped-error bug affected every namespace, not just DFS.
That was an inference, so I probed it: ask each namespace for an object that does
not exist and see what comes back.

| tool | before | after |
|---|---|---|
| `ad_get_user` | NotFound | NotFound (was already correct) |
| `dns_get_zone` | NotFound | NotFound |
| `dns_list_records` | RemotingFailure | **NotFound** |
| `dfsn_get_namespace` | **silent empty** (row 26) | NotFound |
| `gpo_get` | **fabricated all-null GPO** | NotFound, `data: null` |
| `dhcp_scope_statistics` | RemotingFailure | RemotingFailure (deliberate, below) |
| `endpoint_services -name X` | empty | empty — correct, a filter matching nothing is a real empty |

### The worst one: `gpo_get` invented a GPO

`Get-GPOReport` fails non-terminating for a missing GPO, so `$xmlText` was null,
`[xml]$null` produced an empty document, and every field read as `$null`. The tool
returned a **structurally complete GPO object with all-null values**. Worse than an
error and worse than an empty: an agent sees an object and concludes the GPO exists.

### A second bug found in the same script, on a real GPO

`@($gpo.LinksTo | ForEach-Object {...})` — an unlinked GPO has no `LinksTo`
element, and piping `$null` through `ForEach-Object` still emits one object with
all-null fields. So:

| | before | after |
|---|---|---|
| `gpo_get "Dev Baseline"` (unlinked) | `linksTo: [{"som":null,...}]` — **claims one link** | `linksTo: []` |
| `gpo_get "Default Domain Policy"` (linked) | `linksTo: [{"som":"ds.team",...}]` | unchanged |

This contradicted `gpo_unlinked`, which correctly reported "Dev Baseline" as
unlinked — the same server, two tools, opposite answers. Confirmed still
consistent after the fix.

### Envelope-shape regression caught while fixing

Adding `-ErrorAction Stop` made the missing-GPO case raise out of the tool as a
hard `ToolError` instead of an envelope. `gpo_get` now catches `RemotingError` and
returns `data: null` + `errors:[NotFound]`, matching the contract every other tool
follows.

### Deliberately not "fixed"

DHCP's `"Failed to get scope information for scope X on DHCP server Y."` stays
`RemotingFailure`. It is emitted for a missing scope, but the wording is generic
enough that a permission or service failure could produce it too, and claiming
NotFound would assert a scope does not exist when the real problem may be access.
Recorded rather than guessed.

424 tests pass.

## Row 28 — lab-DFS1 exists; dfs namespace validated as far as the lab allows

**I was wrong that the lab had one host.** `aws ssm describe-instance-information`
lists only *running, SSM-managed* instances; `aws ec2 describe-instances` shows
eight, including **`lab-DFS1`** (`i-0bb312f20e70df2ef`), plus `lab-DHCP1` and
`lab-MGMT1` — all stopped. Two prior rows reasoned from the filtered view. When a
query returns one row, check whether the query was filtered before concluding the
world has one row.

Started lab-DFS1, validated, stopped it again (returned to its found state).

### What lab-DFS1 has

All 7 `Get-Dfsr*` cmdlets **present**, plus `Get-DfsnRoot`; WinRM running. So the
`dfsr_*` tools are reachable in principle — the missing-role blocker that stalled
this namespace all audit was an artefact of only ever looking at the DC.

But: `GROUPS=0`, `ROOTS=0`. **No replication groups and no namespaces exist**, so
there is still no data to shape or project against.

### The real finding: the whole dfs namespace needs delegation

Every domain-wide DFS read failed over PSRP/NTLM:

```
dfsn_list_namespaces -> Can't enumerate DFS namespaces in "ds.team" domain
                        Access to a CIM resource was not available to the client.
```

The identical cmdlets succeed when run **locally on lab-DFS1 as SYSTEM** via SSM.
The difference is the second hop: DFS cmdlets resolve domain DFS data by querying
AD *from the target host*, and an NTLM PSRP session carries no credential for it.

This is a production-relevant limitation, and the module docstring previously
flagged it for **two** tools (`dfsr_backlog`, `dfsr_health`) when it actually
governs **the entire namespace**. Docstring corrected.

| | before | after |
|---|---|---|
| `dfsn_list_namespaces` under NTLM | `RemotingFailure` | **`AccessDenied`** |

`RemotingFailure` points an operator at the network; the problem is delegation.
`dfsr_*` messages ("Could not get the computer named * … An operation error
occurred") stay `RemotingFailure` — that wording does not identify itself as an
auth failure, and guessing would repeat the DHCP mistake from row 27.

### Status of the 12 dfs tools

| | status |
|---|---|
| `dfsn_*` (5) | Execute, parse, and return correct envelopes. Shown live to fail *correctly* (AccessDenied) under NTLM and to return clean empties on the DC. No real-data shaping — none exists. |
| `dfsr_*` (7) | Reachable on lab-DFS1; still **UNVALIDATED against data**. Both blockers are environmental: no replication groups exist, and NTLM cannot make the second hop. |

Fully validating this namespace needs a lab with actual DFS data and a Kerberos
path with delegation. Neither is a code change, and creating the data would be a
write, which the invariants forbid.

**Access-path caveat, stated plainly:** the SSM tunnel maps `localhost:5985`, and
`/etc/hosts` pins only `lab-dc1.ds.team`. Adding an alias for lab-DFS1 was denied
(persistent system change), and an IP target is rejected by HTTP.sys
("Bad Request - Invalid Hostname"). So lab-DFS1 was reached through the existing
`lab-dc1.ds.team` alias pointed at its tunnel — `hostname` returned `lab-DFS1`,
confirming the target. Envelopes therefore recorded `target_server:
lab-dc1.ds.team` while actually talking to lab-DFS1. The measurements are real;
the label in them is not.

425 tests pass.

## Row 29 — DFS test data: authorized, but not creatable by any safe path

The user explicitly authorized creating DFS test data on lab-DFS1 (a member
server, not the DC) to finish shaping the namespace. It could not be done, and
the reason is worth recording because it is the same wall the tools themselves
hit in row 28.

Creating a **domain-based** DFS namespace or replication group writes to AD, so
it needs network credentials on lab-DFS1. Every available path failed:

| route | outcome |
|---|---|
| SSM RunPowerShellScript (runs as SYSTEM) | `New-DfsReplicationGroup` -> "The user has insufficient access rights"; `New-DfsnRoot` -> "Access to a CIM resource was not available". The machine account has no rights to create these AD objects. |
| PSRP as ds-admin over NTLM | Same second-hop failure as row 28. |
| Scheduled task running as ds-admin | Correctly refused: it would have written the domain-admin password into SSM command history and left a persistence mechanism on the host. Not retried. |
| CredSSP delegation | `requests_credssp` not installed client-side, and CredSSP is not enabled server-side. |

This is not a limitation of the MCP server. It is the standard Windows
double-hop, and it means **any deployment reading DFS through this server needs
Kerberos with delegation** — the row-28 finding, now confirmed from the write
side as well.

Leftovers from the failed attempt (two directories, two SMB shares) were removed;
lab-DFS1 verified back to `SHARES=0`, `ROOTS=0`. No scheduled task was ever
created.

**To finish this namespace**, someone with an interactive logon on lab-DFS1
(RDP / Fleet Manager, as a domain admin) runs:

```powershell
New-Item C:\DFSRoots\public -ItemType Directory -Force
New-SmbShare -Name public -Path C:\DFSRoots\public -FullAccess Everyone
New-DfsnRoot -TargetPath \\lab-DFS1.ds.team\public -Type DomainV2 -Path \\ds.team\public
New-DfsReplicationGroup -GroupName RG-Audit
New-DfsReplicatedFolder -GroupName RG-Audit -FolderName RF-Audit
Add-DfsrMember -GroupName RG-Audit -ComputerName lab-DFS1
```

Then the 12 dfs tools can be benchmarked and shaped against real rows like the
other five namespaces. Until then dfs stays: reachable and correctly-erroring,
unvalidated against data.

## Row 30 — bug-class sweep: the four live-found bugs were patterns, not incidents

The bugs in rows 26/27 were each found in one place. They are *classes*, so a
7-agent sweep hunted their signatures across all 38 registered scripts and the
shared executor path: 27 claims raised, 15 survived an adversarial pass.

**The verification pass refuted zero of 15, which is not a credible result** — a
skeptic that kills nothing is not verifying. Every surviving claim was therefore
re-checked by hand against the source before anything was changed, and the list
below is only what that second pass could prove. Several claims did not survive
it and are recorded as unproven at the end.

### Fixed — provable from language/string semantics, no DC required

| # | site | wrong output | why it is certain |
|---|---|---|---|
| 1 | `ad_get_group` | An **empty group** reports `recursiveCount: null` — "expansion failed" — instead of `0` | `$effective -ne $null` is a *filter* in PowerShell: `@() -ne $null` returns `@()`, which is falsy. Fixed to `$null -ne $effective`. This destroyed the exact unknown-vs-empty distinction the surrounding catch block exists to create. |
| 2 | `_split_per_item_errors` (dfs) | Every per-member `dfsr_health`/`dfsr_backlog` failure reported as `RemotingFailure`, including "Access is denied" | The code hardcoded `ErrorCode.REMOTING_FAILURE`. Per row 28 the *most common* cause here is the double-hop, i.e. AccessDenied. Now classified. |
| 3 | `errors.py` | Our own guards throw `"GPO not found: x"` / `"Target not found: x"` — **no marker matched that wording**, so they classified as `RemotingFailure` | Pure string matching, verified: `classify_ps_error("GPO not found: X")` returned RemotingFailure. The live gpo_get test passed only because PowerShell's *own* message ("was not found") hit a different marker — the guard I added in row 27 was silently miscategorised. |
| 4 | `gpo_rsop_gpresult` | A computer with **zero applied GPOs** returns `appliedComputerGpos: [null]` instead of `[]` | Identical XML shape to the live-confirmed `linksTo` bug: absent element is `$null`, and `$null | ForEach-Object` still emits one item. |
| 5 | `gpo_links_by_target` | An OU with no links could report one all-null link; a nonexistent target could return a fabricated object | Same two shapes as the live-confirmed pair. Added `-ErrorAction Stop`, a not-found throw, and a `Where-Object { $_.GpoId }` guard. |
| 6 | `gpo_analyze_scan` | A GPO whose report fetch fails yields a blank analysed row instead of a recorded scan error | `-ErrorAction Stop` so it reaches the per-GPO catch that already exists to record it. |
| 7 | `gpo_set_status` (write, gated) | Dereferences a possibly-null `$gpo` | Guard added. Does not touch the gate, dry_run, or confirm. |

Note on #3: it is a defect *in the fix from row 27*. Adding a guard is not the
same as the guard being reported correctly, and the live test that "passed" was
passing for a different reason than I assumed.

### Deferred — real candidates, but changing them needs live evidence

Removing `-ErrorAction SilentlyContinue` changes what *fails* rather than what is
returned, and could turn a currently-working tool into an erroring one if the
suppressed error is benign. With the lab shut down these cannot be validated, and
the invariant forbids merging them blind:

- `_SCOPES_WITH_STATS_SCRIPT` (dhcp) — suppression on `Get-DhcpServerv4Scope` /
  `...ScopeStatistics` hides a per-server failure as "zero scopes".
- `gpo_unlinked_scan` — suppression on the SYSVOL enumeration makes an access
  failure indistinguishable from "no orphan folders".
- `gpo_search_all_settings` — per-GPO `Get-GPOReport` has neither `-ErrorAction
  Stop` nor a try/catch, so one unreadable GPO is skipped silently.
- `gpo_rsop_gpresult` — `gpresult.exe` stderr discarded via `2>$null`, so the
  double-hop failure its own docstring warns about surfaces as an empty result.

### Not proven, not changed

`ad_get_user`'s `spnCount = @($_.ServicePrincipalName).Count` was claimed to
return 1 for users with no SPN. `@($null).Count` is indeed 1 — but AD cmdlets
return an *empty collection*, not `$null`, for an unset multi-valued attribute,
which yields 0 correctly. Left alone: changing it needs a live check, and
guessing would be the row-27 DHCP mistake again.

429 tests pass.

## Row 31 — endpoint_triage reported a blind machine as a healthy one

The worst defect in the sweep, and the one whose consequence is largest: this is
the tool an operator points at a sick host.

Every area of `endpoint_triage` already had a `try/catch` that records
`{error: ...}`. **The catches could not fire.** The queries inside used
`-ErrorAction SilentlyContinue`, or no `-ErrorAction Stop` at all, so a
non-terminating failure never became an exception — the area just came back
empty:

| area | on failure returned | which reads as |
|---|---|---|
| `storage` | `[]` | no disks are low on space |
| `services` | `[]` | no auto-start services are stopped |
| `logon` | `failedLogons: [], lockouts: []` | no failed logons, no lockouts |
| `network` | empty adapter/ip/dns lists | nothing to report |

And the second half, in Python: `_triage_flags` checks `isinstance(x, list)`, so
an area that *did* record an error is not a list and produced **no flag at all**.
`flags` is the summary a model reads first. A host whose Security log or CIM the
service account cannot read — an ordinary ACL restriction — came back with an
empty flag list: a clean bill of health for a machine nobody could see.

**Fixes, both sides:**
- `-ErrorAction Stop` on the CIM and Get-Net* queries, so the existing catches
  fire. Empty is not an error case for these, so Stop is safe.
- `Get-WinEvent` is deliberately **not** given `Stop`: it reports "No events were
  found matching the specified selection criteria" *as an error* when a filter
  matches nothing, which is exactly the normal case. Suppression stays, and the
  error is now inspected (`-ErrorVariable evErr`) and re-thrown only when it is
  not that benign message. Getting this wrong would have made every quiet host
  look broken — the inverse bug.
- `_triage_flags` emits `"<area>: UNAVAILABLE — <error>"`, first in the list.

A genuinely quiet area still produces no flag: unavailable ≠ healthy, but empty
still means empty. Asserted both ways in
`test_triage_flags_never_report_health_for_an_area_that_failed`.

431 tests pass. Unvalidated against a live host (lab is shut down at the user's
instruction); the Python half is fully unit-tested, the PowerShell half is
asserted against the script source.

## Row 32 — production-readiness review (8 dimensions, adversarially verified)

Ran an 8-dimension review over every unpushed change (gate/security, executor,
per-namespace tools, deploy, services, logging, server surface), each finding
adversarially verified against source with a quoted-evidence requirement, then
re-checked by hand. 27 claims raised → the ones below survived and were fixed.

### CRITICAL

| area | defect | fix |
|---|---|---|
| `endpoint_run` classifier | **Gate bypass.** `_classify_command` scanned the whole string for Verb-Noun pairs and returned "read" if those were read verbs, so `Get-Date; ri C:\x` passed — one innocent cmdlet vouched for a Remove-Item alias. endpoint_run is an always-on read tool with no gate/confirm/audit, so this ran writes on a live host. | Prove EACH statement read (depth-aware split preserving `;` inside `@{}`); deny destructive aliases, property-setters, bare `&`. 8 attacks blocked, all reads incl. `[math]::Round` kept. |
| `ad_reset_user_password` | Plaintext new password echoed in the dry-run envelope (the default path) to the client. | Redact. |
| `fan_out` | `with ThreadPoolExecutor` blocks on `__exit__` until a hung DC's thread finishes, defeating the per-future timeout. | `shutdown(wait=False, cancel_futures=True)`. |
| `git_service.stage_xml_changes` | Staged `*.xml`; write tools produce `*.yaml` → empty commits. | Stage both. |
| `git_service` branch validation | Accepted leading `-` → `-f` reaches git as a flag. | Reject. |
| No Dockerfile | Chart deploys `winfra-mcp-server:<tag>`; nothing built it. | Multi-stage Dockerfile + CI build step. |

### MAJOR

annotate.py mislabelled 9 GitOps mutators readOnlyHint=True; token mask missed
the percent-encoded form; `gpo_import` lacked the confirm guard `gpo_restore`
has; `MemberOf` collapsed to a string for single-group users; the MCP log
handler awaited the client send on the worker thread (a stalled transport hung
the tool call); `MCP_HTTP_PATH` was set by the chart but ignored by the app;
the instructions text over-claimed a universal envelope; the byte cap counted
code points, not UTF-8 bytes. All fixed.

### Also

Greened the CI lint gate (was red on 24 ruff findings, so nothing could ship);
one was a real latent bug — `lstrip("system.")` mangles `"math"→"ath"`, replaced
with `removeprefix`. Wired the dropped `total=` into two envelopes. Upper-bounded
pyyaml/pypsrp for reproducible builds.

### Not fixed (stated, not silently dropped)

- **The 10 GitOps write tools are ungated** — always registered, no
  MCP_ENABLE_WRITES gate, relying on their own PR/branch-protection model.
  Correctly labelled as writes now, but gating them behind the write gate is an
  architectural change left for a decision, not made blind.
- **Image build not completed in this environment.** `docker build --check`
  passes and every consistency check (entrypoint↔pyproject, port↔chart,
  deps↔kerberos) holds, but a full build could not run locally: this Docker
  Desktop fails apt-GPG verification even for `apt-get install ca-certificates`
  on the stock python base, independent of the Dockerfile. Builds on real Linux
  CI. Not worked around by disabling GPG verification (a security downgrade).

450 tests pass; ruff clean.
