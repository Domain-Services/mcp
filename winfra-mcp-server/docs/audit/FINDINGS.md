# FINDINGS — audit rubric applied per tool

Generated 2026-07-27 from the per-namespace rubric pass, grounded in the code.

Validation column: `DEFINITION_ONLY` = safe to change without lab evidence;
`NEEDS_LAB` = must be benchmarked before and after per the change protocol.

**128 tool rows** — OK 102 · FIX 15 · CONSOLIDATE 11 · DROP 0

Most tools are OK, deliberately. The docstrings carry real domain traps (per-DC
`LockedOut`, the 9-14 day LastLogonDate lag, the `userAccountControl` bitmask,
"an empty result is the answer") — the highest-value tokens in this repo. The
rubric protected them; none were proposed for trimming.

The recurring actionable pattern is **filtering done in Python that belongs on
the DC**, and **bare `str` args whose docstrings already name the only legal values**.

## Actionable rows

| ns | tool | verdict | finding | est. saving | validation |
|---|---|---|---|---|---|
| ad | `ad_search` | **FIX** | Single most expensive tool (561 wire tok = 279 desc + 229 schema). Docstring content (bitmask OIDs, empty-result hint, safe LDAP-param note) is genuine domain-trap value — do not cut. But `properties: list[str] \| str \| None` is a 3-branch union purely to ... | ~20-40 tok if properties collapsed to list[str]-only (forces callers t | DEFINITION_ONLY |
| ad | `ad_list_computers` | **FIX** | limit/offset are bare `int` with no bound, repeated across nearly every paginated tool in this file. paginate() already slices in Python after Get-ADComputer returns the full OU/domain — for a large computers OU this is a full population fetch every call re... | 0 (docstring already correct); flagging as known cost, not double-coun | NEEDS_LAB |
| ad | `ad_replication_status` | **FIX** | Response includes both `partners` (full paged list) and `failing` (a Python-side filter of the same rows) in one payload — for a healthy domain (the common case) `failing` is `[]` and is dead weight; for an unhealthy domain, `failing` duplicates rows alread... | guess: on a healthy domain, empty [] costs ~0; on an unhealthy one wit | NEEDS_LAB |
| ad | `ad_user_memberof` | **CONSOLIDATE** | Overlaps ad_get_group's already-included member-expansion and, more directly, duplicates data reachable via ad_get_user's MemberOf field (ad_get_user already returns `MemberOf` per its Select-Object list at ad_domain.py line 139) plus ad_search with memberO... | ~139 tok removed from base catalogue cost if merged into ad_get_user a | DEFINITION_ONLY |
| ad | `ad_whoami_domain` | **CONSOLIDATE** | Returns PDCEmulator/RIDMaster/InfrastructureMaster plus domain_controllers/dc_count — this is a strict subset of ad_fsmo_roles (which also has SchemaMaster/DomainNamingMaster/DomainMode/ForestMode) plus the DC list. The two tools independently call Get-ADDo... | ~107 wire tok (one tool's full catalogue entry) if merged; desc+schema | NEEDS_LAB |
| ad | `ad_set_user_enabled` | **CONSOLIDATE** | Already consolidates Enable-ADAccount/Disable-ADAccount behind one bool arg — good pattern, nothing further to merge here. Listing to confirm coverage, not to recommend a change. | n/a | DEFINITION_ONLY |
| ad | `ad_add_group_member` | **CONSOLIDATE** | Sibling of ad_remove_group_member; both wrap Add-/Remove-ADGroupMember with identical (group_identity, member_identity, server) shape, differing only in the destructive-confirm gate on remove. Could merge into one 'ad_group_membership' tool with `action: Li... | guess, small (~50-80 tok combined) since both tools are already lean;  | NEEDS_LAB |
| gpo | `gpo_links` | **FIX** | Docstring line 1 'Links for a GPO, or the link state of an OU/site/domain target.' is fine, but the tool silently no-ops both branches into one signature: pass neither gpo_guid nor target and you get a hand-rolled error envelope instead of a raised validati... | 0 | DEFINITION_ONLY |
| gpo | `gpo_version_drift` | **CONSOLIDATE** | gpo_inventory duplicates gpo_version_drift's entire fan-out + drift-detection logic inline (same by_guid loop, same drifted flag) instead of calling it. Recommend extracting a shared helper both call; keep the standalone tool for the cheap-check case. UNVAL... | ~150-250 wire tokens if standalone tool later dropped and folded into  | DEFINITION_ONLY |
| gpo | `gpo_rsop` | **FIX** | Docstring already documents the gpresult/PSRP limitation clearly (good, don't touch that). Concrete fix: gpresult.exe stderr is swallowed (2>$null) and failure is indistinguishable from 'zero applied GPOs' — no $LASTEXITCODE check. Add an explicit error fie... | 0 | DEFINITION_ONLY |
| gpo | `gpo_inventory` | **CONSOLIDATE** | Bundles gpo_list + gpo_unlinked_scan + a re-implemented copy of gpo_version_drift's fan-out loop (lines 807-826 are a near-verbatim duplicate of gpo_version_drift's body, lines 740-758). Extract a shared `_version_drift(dcs)` helper used by both tools inste... | 0 wire; saves ~20 lines of duplicated source | DEFINITION_ONLY |
| gpo | `gpo_set_link_order` | **CONSOLIDATE** | gpo_set_link_order and gpo_set_enforced both do nothing but call Set-GPLink with one differing param (Order vs Enforced) on the same (guid, target) pair. Consolidate into one gpo_set_link(guid, target, order: int = 0, enforced: bool \| None = None, server='... | ~150-230 wire tokens (guess — cuts one tool definition from the catalo | DEFINITION_ONLY |
| gpo | `gpo_set_enforced` | **CONSOLIDATE** | See gpo_set_link_order — merge into a single gpo_set_link tool with optional order/enforced args; same cmdlet, same non-destructive risk profile, same (guid,target) call shape. UNVALIDATED estimate. | ~150-230 wire tokens (guess) | DEFINITION_ONLY |
| dns | `dns_list_servers` | **FIX** | probe() calls run_cmdlet(dc, "Get-DnsServerSetting", {"All": True}) purely to see if the call succeeds, then discards the entire settings blob and returns only {server, reachable}. FIX: replace probe body with a lighter call (e.g. Get-DnsServerSetting witho... | guess: ~200-400 tokens per multi-DC call currently transiting then dis | NEEDS_LAB |
| dns | `dns_list_zones` | **FIX** | paginate() slices in Python after Get-DnsServerZone returns every zone (known repo-wide pattern). No server-side -First/-Skip exists on Get-DnsServerZone, so the concrete fix is documentation: state in the docstring that limit/offset are Python-side only, m... | 0 (documentation only) | DEFINITION_ONLY |
| dns | `dns_get_zone` | **FIX** | Fetches ALL zones via Get-DnsServerZone with no filter, then does `next((z for z in zones if z.get("ZoneName")==zone_name), None)` in Python — one zone wanted, whole domain's zone list transits the wire. Get-DnsServerZone supports -Name for exact-match serv... | guess: scales with zone count; large in a domain with 50+ zones | NEEDS_LAB |
| dns | `dns_list_records` | **FIX** | rr_type filter is applied in Python after Get-DnsServerResourceRecord returns the full zone (docstring already admits this can truncate before the filter runs). Get-DnsServerResourceRecord supports -RRType natively. FIX: when rr_type is set, pass {"ZoneName... | guess: large fraction of a busy mixed-type zone when rr_type given | NEEDS_LAB |
| dns | `dns_list_conditional_forwarders` | **CONSOLIDATE** | Fetches ALL zones via Get-DnsServerZone (no filter) then filters `z.get("ZoneType")=="Forwarder"` in Python. Get-DnsServerZone supports -Type Forwarder server-side. Merge into dns_list_zones by adding an optional `zone_type: str = ""` arg mapping to Get-Dns... | ~228 tokens removed from catalogue (119+109 wire_tokens for both merge | NEEDS_LAB |
| dns | `dns_stub_zones` | **CONSOLIDATE** | Same shape as dns_list_conditional_forwarders: fetches all zones, filters ZoneType=="Stub" in Python instead of Get-DnsServerZone -Type Stub. Merge into dns_list_zones per the zone_type arg proposed above rather than fixing the filter location in place, whi... | counted jointly with dns_list_conditional_forwarders row (~228 tokens  | NEEDS_LAB |
| dns | `dns_zone_transfer_settings` | **FIX** | Fetches ALL zones via Get-DnsServerZone with no filter to find one zone by name, then extracts only 4 fields and drops the rest. Same pattern as dns_get_zone. FIX: call Get-DnsServerZone with {"Name": zone_name} to filter server-side; keep the 4-field extra... | guess: scales with total zone count vs the 1 zone actually needed | NEEDS_LAB |
| dhcp | `dhcp_domain_scope_health` | **CONSOLIDATE** | Near-duplicate of dhcp_find_scope(query=""): both fan out over every AD-authorized DHCP server and return per-scope PercentageInUse. dhcp_domain_scope_health calls the raw Get-DhcpServerv4ScopeStatistics cmdlet directly (no join to the dhcp_scopes_with_stat... | 122 tokens/call removed from closed-gate catalogue | DEFINITION_ONLY |
| dhcp | `dhcp_list_scopes` | **FIX** | Returns raw Get-DhcpServerv4Scope (name/description/state/ranges) with zero stats. A caller wanting "scopes on server X with free-IP counts" must call this AND dhcp_scope_statistics -- 2 round trips to the same server -- when the repo already has a script (... | 0 (no new tool; default response unchanged) | NEEDS_LAB |
| dhcp | `dhcp_set_scope_state` | **FIX** | destructive_target="scope_id" with confirm gate correctly applied, but `state: str` should be `Literal["Active", "Inactive"]` per the audit's own bounded-arg criterion instead of bare str -- a bad value currently only errors late from the cmdlet. | marginal (schema enum vs free str, no meaningful token delta) | DEFINITION_ONLY |
| dhcp | `dhcp_create_scope` | **FIX** | Same issue as dhcp_set_scope_state: `state: str = "Active"` should be `Literal["Active", "Inactive"] = "Active"` for a bounded arg per the audit's criterion (A). | marginal | DEFINITION_ONLY |
| endpoint+dfs | `endpoint_run` | **FIX** | Wire cost is highest in this namespace (406 tok) mostly from prose. Docstring lines 447-452 ('Prefer the purpose-built tools... * endpoint_triage ... * endpoint_services / endpoint_eventlog / endpoint_snapshot...') duplicate information already visible in e... | ~100-120 tokens (doc trim only, no schema/behavior change) | DEFINITION_ONLY |
| endpoint+dfs | `dfsn_list_folder_targets` | **FIX** | Only tool in the dfsn/dfsr list-family with no limit/offset params (compare dfsn_list_folders, dfsr_list_members, etc., which all take limit/offset) -- inconsistent, and a busy namespace root could return many targets with no way to page. Add limit/offset m... | — | DEFINITION_ONLY |

## Consolidation proposals — RECORDED, NOT ACTIONED

Merging renames a tool a client may depend on, which is an explicit stop-and-ask.

### `ad_get_user(identity, server, recursive_groups: bool=False)`
- **Replaces:** `ad_get_user`, `ad_user_memberof`
- **Rationale:** ad_get_user already returns a flat MemberOf list; ad_user_memberof's only distinct value is nested/transitive resolution via Get-ADPrincipalGroupMembership. Folding it in as an opt-in flag removes a 139-wire-token tool from the base catalogue without losing capability.
- **Risk:** Callers that want ONLY group membership (not the full user record) would now pay for a bigger response; also changes the tool's single-cmdlet-per-call simplicity into a conditional two-cmdlet script. Medium risk — needs a check of real caller usage patterns before merging.

### `ad_domain_summary(detail: Literal['fsmo','full']='fsmo')`
- **Replaces:** `ad_whoami_domain`, `ad_fsmo_roles`
- **Rationale:** Both call Get-ADDomain independently and ad_whoami_domain's FSMO fields (PDCEmulator/RIDMaster/InfrastructureMaster) are a strict subset of ad_fsmo_roles's. One merged tool avoids the duplicate Get-ADDomain round trip when a caller wants both overview and FSMO data, and removes ~107 wire tokens of catalogue overhead for the smaller tool.
- **Risk:** Low-medium — the two tools currently have different Returns shapes (dc_count/domain_controllers vs DomainMode/ForestMode); merging changes the response envelope shape callers may already depend on. Needs a compat-shim or version bump, and is UNVALIDATED without knowing actual call frequency of each.

### `gpo_set_link(guid, target, order: int = 0, enforced: bool | None = None, server='', dry_run=True)`
- **Replaces:** `gpo_set_link_order`, `gpo_set_enforced`
- **Rationale:** Both tools are one-line wrappers over the same Set-GPLink cmdlet on the same (guid,target) pair, differing only in which single param they set. One tool with two optional args (order, enforced) covers both call patterns, including 'set both in one call' which today requires two round trips.
- **Risk:** Low — non-destructive cmdlet, no gating change needed. Callers of the old names must be migrated in one PR that updates both tool registrations together. UNVALIDATED (no live DC to confirm Set-GPLink accepts both params in one call, though docs say it does).

### `shared _version_drift(dcs) -> (by_guid, errors) helper used internally by both gpo_version_drift and gpo_inventory`
- **Replaces:** `gpo_version_drift (internal duplication only — tool itself stays)`, `gpo_inventory (internal duplication only — tool itself stays)`
- **Rationale:** gpo_inventory's drift block (lines 807-826) is a near-verbatim copy of gpo_version_drift's body (lines 740-758). Pure DRY/maintainability finding — the two public tool schemas/wire cost are unaffected, only source duplication.
- **Risk:** None — pure refactor, no behavior change, no live measurement needed.

### `dns_list_zones(zone_type: str = "")`
- **Replaces:** `dns_stub_zones`, `dns_list_conditional_forwarders`
- **Rationale:** Both dropped tools are dns_list_zones filtered to one hardcoded ZoneType value, with the filter incorrectly applied in Python after fetching all zones. Add zone_type ("Stub"|"Forwarder"|"Primary"|"Secondary") to dns_list_zones mapping to Get-DnsServerZone -Type, fixing the server-side-filter bug and removing two near-duplicate tool definitions in one move.
- **Risk:** Low — Get-DnsServerZone -Type is a documented, stable parameter; existing callers of dns_list_zones with no zone_type keep current behavior unchanged.

### `dhcp_find_scope`
- **Replaces:** `dhcp_domain_scope_health`
- **Rationale:** Both fan out over every AD-authorized DHCP server and surface per-scope PercentageInUse; dhcp_find_scope's joined script (scope name+description+state+stats) is a strict superset of dhcp_domain_scope_health's raw-cmdlet output (ScopeId+stats only, no name). Calling dhcp_find_scope(query="") gets the same domain rollup with better data at the same fan-out cost; the above_90pct summary is recoverable by filtering the already percentageInUse-sorted result.
- **Risk:** Low functional risk, but response shape changes from {server: {scopes, summary}} to a flat sorted list, so any caller depending on per-server grouping or the explicit above_90pct array needs updating. No live-DC benchmark available to confirm identical timing (UNVALIDATED).

### `endpoint_triage(areas default including 'os,services,events')`
- **Replaces:** `endpoint_snapshot`
- **Rationale:** endpoint_snapshot's fields (os/uptime, autoStopped services, recentSystemErrors) are a strict subset of endpoint_triage's default area set (os,storage,services,events) plus triage adds storage and threshold flags for free. Two tool definitions (163+340=503 wire tokens) doing overlapping one-host-one-session snapshots could become one.
- **Risk:** UNVALIDATED and non-trivial: field names/shapes differ (flat object with freeMemMB/totalMemMB/lastBoot vs an areas-keyed dict), and endpoint_collect's fan-out calls the registered PowerShell script 'endpoint_snapshot' directly (not the MCP tool), so dropping the *tool* doesn't touch that fan-out path. A caller relying on the exact snapshot shape would break. Needs a live DC to confirm equivalence before merging; do not do this blind.

### `dfsn_get_namespace(with optional folder_path arg, folder-detail-only mode)`
- **Replaces:** `dfsn_get_referral_settings`
- **Rationale:** Both tools call Get-DfsnRoot -Path underneath; dfsn_get_referral_settings is really 'dfsn_get_namespace but return root[0] instead of a list, and optionally also fetch one folder.' A single tool with an optional folder_path param removes one full tool definition (204 wire tokens) from the catalog.
- **Risk:** Low-medium: current dfsn_get_namespace returns 'root' as a list (root targets fan-out use case) while referral_settings returns root[0] as a single object -- callers depend on that shape difference. Per the dfs-namespace UNVALIDATED constraint in this task, this is a proposal only, not something to apply without confirming on a live DFS-N deployment.

