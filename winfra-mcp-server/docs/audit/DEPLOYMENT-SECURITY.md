# Deployment & security posture — what actually protects this server

Written 2026-07-27 as part of the audit (rubric section E). States assumptions
explicitly so they can be challenged, rather than leaving them implied.

## What authenticates the streamable-HTTP transport?

**Nothing in this server.** That is the finding.

`app/main.py` starts FastMCP with `transport=streamable-http` and no `auth=`
provider. Any client that can reach the pod's port 8000 can call every registered
tool. The MCP spec treats servers as OAuth 2.1 resource servers and expects
`Authorization: Bearer` validated against an authorization server; this server
implements none of that.

**The assumption being relied on**, which must be verified per deployment:

1. The OpenShift `Route` is not publicly exposed, or an OAuth proxy / API gateway
   in front of it authenticates callers.
2. The pod's Service is reachable only from inside the namespace/cluster network.

If neither holds, the server is an unauthenticated remote-execution surface for
the AD domain. Note the write gate does **not** save you here: with writes enabled
for any namespace, an unauthenticated caller reaches those tools too.

**Recommended, in order of effort:**
- Front the Route with `oauth-proxy` (the OpenShift-native option) or an
  ingress-level JWT check. Cheapest and requires no code change.
- A `NetworkPolicy` restricting ingress to the namespaces that need it.
- Native MCP auth in FastMCP (`auth=`), which would make the server a proper
  resource server — the correct long-term fix, unimplemented here.

### What the chart does about it (added 2026-07-27)

The server still authenticates nobody — that is a code change and is not done.
What changed is that the chart no longer lets you expose it silently.

| Default | Behaviour |
|---|---|
| `route.enabled=false` | No Route is created. Reachable only in-cluster. This was already the default and is the safe posture. |
| `route.enabled=true` | `helm install` prints a blocking-visibility warning naming the exposure, and says so again if `networkPolicy.enabled` is false. |
| `networkPolicy.enabled=false` | No policy. Any pod in the cluster can reach port 8000. |
| `networkPolicy.enabled=true`, `from: []` | **Deny all ingress.** An empty allow-list fails closed; it must not read as "allow everything". |
| `networkPolicy.enabled=true` with `from:` | Only those peers reach port 8000. |

Verified by rendering the chart in all four states, e.g.:

```yaml
networkPolicy:
  enabled: true
  from:
    - namespaceSelector:
        matchLabels: {kubernetes.io/metadata.name: agents}
```

Egress is deliberately unrestricted: the pod must reach AD DNS, the KDC and WinRM
on every DC, and pinning those to CIDRs in this chart would break silently the
first time a DC is replaced.

### Verified: `auth=` is available, not aspirational

Checked against the pinned FastMCP **3.4.4** rather than assumed from docs —
`FastMCP.__init__` accepts `auth`, and `fastmcp.server.auth` ships
`TokenVerifier`, `RemoteAuthProvider`, `OAuthProvider`, `AuthProvider`. So
`RemoteAuthProvider` + a `TokenVerifier` pointed at your IdP is implementable
today without a version bump. It is not implemented here because it needs an
authorization server to validate against, which is a deployment decision.

## What actually stops a destructive call today

Three layers, all inside the server, none of which authenticate the caller:

| Layer | Mechanism | Tested by |
|---|---|---|
| Registration | `MCP_ENABLE_WRITES` **and** `MCP_ENABLE_WRITES_<NS>` must both be true or the tool is never registered — invisible, not merely refused | `test_gated_write_tools_are_not_exposed_by_default` |
| Plan-first | every write tool defaults to `dry_run=True` and returns a plan | `test_endpoint_exec_defences` |
| Confirmation | destructive tools require `confirm == <target name/id>` | `test_destructive_requires_matching_confirm`, `test_endpoint_exec_defences` |

`endpoint_exec` — the one tool that runs caller-supplied PowerShell — now has all
three exercised together in a single test, rather than relying on the generic
write-gate test.

## Response ceiling

`MCP_MAX_RESPONSE_BYTES` (default 400,000) is enforced in `_parse_json_output`,
so every tool inherits it. Exceeding it raises `Unsupported` with a message naming
the way out (limit/offset, or a filter argument). Measured motivation:
`dns_list_records` was 31 KB for twenty rows before projection.

## Fan-out tail behaviour

`fan_out` runs `fanout_workers` (default 8) in parallel and waits
`psrp_timeout + 15` per host. A dead DC degrades to a structured error and does
not fail the call (`test_fan_out_tail_one_dead_host_does_not_fail_the_call`).

Worst case if **every** DC hangs, at the current defaults:

| DCs | Worst-case wall clock |
|---|---|
| 8 | 1.2 min |
| 49 | 8.8 min |
| 200 | 31.2 min |

This is a real exposure for `ad_locked_out_users`, `ad_replication_status` and
`gpo_version_drift` on a large estate. It is **not** fixed: mitigations are a
lower `AD_PSRP_TIMEOUT` for fan-out paths, more workers, or an overall deadline
that returns partial results. Flagged rather than silently changed, because
lowering the timeout trades correctness (slow-but-alive DCs) for latency.

## Credential handling

- `psrp_password`, `git_token`, `backend_api_token`, `bitbucket_token` are
  `field(repr=False)` — they do not appear in a `repr(settings)` in a traceback.
- `AD_PSRP_AUTH=basic` without TLS **fails closed** at startup.
- Kerberos is the default and the server refuses IP/bare-hostname targets under it,
  because neither can mutually authenticate the DC.
- MCP client-facing log notifications drop the free-text `detail` field, which
  routinely embeds the service account and Windows paths.
