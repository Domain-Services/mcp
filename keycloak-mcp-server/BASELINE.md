# Baseline — keycloak-mcp-server audit

Recorded before any optimisation. **0 BAD and the `ok` count are the contract**:
no change may regress them.

Server: **Keycloak 26.6.4** (`quay.io/keycloak/keycloak:26.6`), features
`organization,admin-fine-grained-authz:v1`. Read account `mcp-readonly`
(view-*/query-* only); write account `mcp-writer` (master `admin`).

## Test suites

| Suite | Assertions | Status |
|---|---|---|
| unit (`pytest -q`) | 157 | pass |
| e2e read + Terraform PR (gates closed) | 132 | pass |
| e2e write gate (all gates open) | 73 | pass |
| e2e gate profile (`values-writes-runtime`) | 7 | pass |
| **total e2e** | **212** | pass |

Coverage 62%, `ruff check app/ tests/` clean, `helm lint` clean.

## catalog_sweep tally — the contract

```
135 ok / 1 notfound / 2 denied / 10 skipped / 0 BAD   (of 148)
```

- **notfound (1)** `get_active_realm_key` — `/keys/active/{kty}` 404s for every
  value on 26.6; dead route in the upstream endpoint table.
- **denied (2)** `list_organizations` (needs `manage-realm`),
  `test_client_nodes_available` (needs `manage-clients`) — deliberately not
  granted to a read-only account.
- **skipped (10)** 5 secret-gated (covered by their own stage) + 5 organization
  sub-operations whose parent listing is denied.

## tools/list cost

Sent on every conversation, so this is a fixed context tax.

| Profile | Tools | Tokens | Bytes |
|---|---|---|---|
| default (gates closed) | 16 | **2 154** | 8 591 |
| `values-writes-all` | 58 | **8 813** | 35 168 |

Metadata present: ToolAnnotations **0/58**, tags **0/58**, outputSchema 58/58 —
but every schema is `{"type":"object","additionalProperties":true}`, which tells
a client nothing. Treated as absent.

Ten most expensive definitions (default profile, tokens): `propose_change` 404,
`propose_deletion` 358, `list_keycloak_operations` 215, `keycloak_read` 167,
`render_resource_tf` 138, `list_untracked_clients` 116, `resolve_client_uuid` 91,
`list_clients` 88, `find_user` 88, `get_client` 87.

## Per-operation cost (localhost, warm median of 7)

Full data in `reports/bench-baseline.json`.

| Case | cold ms | warm ms | bytes | tokens | rows |
|---|---|---|---|---|---|
| realms | 7.5 | 6.8 | 8 707 | 2 177 | 2 |
| clients | 6.6 | 5.6 | 10 095 | 2 524 | 9 |
| users | 10.2 | 6.3 | 540 | 135 | 2 |
| groups | 8.2 | 6.5 | 227 | 57 | 1 |
| roles | 5.0 | 4.3 | 761 | 191 | 4 |
| client_scopes | 5.2 | 4.8 | 15 988 | 3 997 | 15 |
| auth_flows | 4.9 | 4.2 | 5 109 | 1 278 | 7 |
| components | 4.4 | 4.3 | 4 814 | 1 204 | 15 |
| realm | 6.8 | 5.2 | 4 332 | 1 083 | 1 |
| events | 6.5 | 5.7 | 17 672 | 4 418 | 41 |
| keys | 8.3 | 4.6 | 1 103 | 276 | 1 |
| **totals (18 cases)** | **113** | **91** | **71 781** | **17 951** | |

Latency is against a container on loopback, so it understates the network
component: the TLS handshake per call costs little here and a great deal over a
real link. Payload size does not have that excuse — `list_client_scopes` at
3 997 tokens and `list_admin_events` at 4 418 are the real problem, and they are
what pagination and `briefRepresentation` address.

## Paging support in the catalog

Of 148 read operations: 18 declare `first`, 18 declare `max`, 11 declare
`briefRepresentation`. Of 75 list-shaped operations, **19 support paging or brief
representation and 56 do not** — so a byte cap is required for the rest; paging
alone cannot bound them.

## Reproduce

```bash
pytest -q
./tests/e2e/run_e2e.sh                                   # tally in stage 1e
python scripts/audit/tool_inventory.py --json reports/inventory-default.json
python scripts/audit/tool_inventory.py --writes-all --json reports/inventory-writes-all.json
KEEP=1 ./tests/e2e/run_e2e.sh                            # leaves a seeded server
E2E_WORK=tests/e2e/.work python scripts/audit/bench_op.py --json reports/bench-baseline.json
```
