# EJBCA compatibility: which interface, and what it can and cannot do

## The target

**EJBCA Community.** Not Enterprise. That rules out a large part of what EJBCA
documentation describes, and it is the first thing to get right.

Nothing in this repository names an EJBCA instance, version or deployment
method, so the target version was not determinable from the repository and the
server detects it at runtime: `get_backend_info` calls EJBCA's own
`/v1/ca/status` and `/v1/certificate/status`, reports the build string EJBCA
returns, and reports per-resource availability. Every tool maps a missing
endpoint to `Unsupported` in `errors[]` instead of inventing a result.

**Verified live against EJBCA CE 9.3.7** (`EJBCA 9.3.7 Community
(afce321eed98ab06bd8cc78e89fc50b73a5b8db4)`), deployed from
`~/pki-eks/k8s/overlays/docker-desktop` on Docker Desktop Kubernetes, with a
client-certificate administrator. Every tool in the table below was executed
against it. What that run changed is recorded under "Verified findings".

## Prerequisite: the REST protocols ship DISABLED

EJBCA CE 9.3.7 starts with every REST protocol off. Until they are enabled,
every endpoint here answers 404 and `get_backend_info` correctly reports the
resources as unavailable — the server is working, EJBCA is simply not serving
the API. Enable exactly what this server reads, nothing more:

```bash
POD=$(kubectl -n pki get pod -l app=ejbca -o jsonpath='{.items[0].metadata.name}')
for p in "REST CA Management" "REST Certificate Management" \
         "REST Certificate Management V2"; do
  kubectl -n pki exec "$POD" -- /opt/keyfactor/bin/ejbca.sh \
    config protocols enable --name "$p"
done
kubectl -n pki exec "$POD" -- /opt/keyfactor/bin/ejbca.sh config protocols status
```

Leave `REST End Entity Management`, `REST Configdump` and the rest disabled:
this server never calls them, and they are the mutating half of the API.

## Interfaces considered

| Interface | Community? | Verdict |
|---|---|---|
| **REST** (`/ejbca/ejbca-rest-api`) | Partly — a subset since **7.9.0.1**: the CA resource and the certificate resource, which includes search, expiry and revocation status. Confirmed present on CE 9.3.7, **v2 certificate search included** | **Selected.** JSON over mutually-authenticated HTTPS; no shell access to the CA host; the exact operations this server needs are in the Community subset |
| **Management REST API** (end entities, profiles, config, CA management) | No — Enterprise | Not used. Out of scope anyway: all of it is mutation or configuration |
| **SOAP Web Service** (`EjbcaWS`) | No — Enterprise | Not used |
| **CLI** (`ejbca.sh` / `clientToolBox`) | Yes | Rejected as the default: it requires shell (or container `exec`) access to the application server, i.e. a much stronger foothold than a view-only administrator certificate, and it returns human-formatted text that has to be scraped. Kept as the documented fallback if a Community build predates the REST subset — see below |
| **Direct database access** | n/a | Explicitly excluded by the task, and correctly so: the certificate tables are internal schema with no compatibility guarantee |
| **Admin Web UI automation** | n/a | Explicitly excluded. Screen-scraping a CA console is neither stable nor auditable |

### Why not Keyfactor Command

`keyfactor-research/command-mcp` targets **Keyfactor Command**, a different
product with its own API and its own agent model. It was read for *tool
concepts* only — what a certificate-management tool surface should look like
(search, details, expiry, status). No Command SDK, endpoint or dependency is
used here; the EJBCA integration is written against EJBCA's own REST interface.

## Authentication

EJBCA authenticates the **TLS client certificate** presented during the
handshake and maps it to an administrator with access rules. That is the
primary mode here (`EJBCA_CLIENT_CERT` / `EJBCA_CLIENT_KEY`). EJBCA 8+
deployments fronted by an OAuth provider can use a bearer token instead
(`EJBCA_OAUTH_TOKEN`).

Consequences worth knowing:

- The REST API is served on the **client-certificate port** (8443 by default).
  Port 8442 is the public/no-auth web and will not give an administrator
  identity.
- `http://` is refused at configuration load: there is no handshake to
  authenticate over cleartext, so it would silently become anonymous access.
- What a tool returns is what **this administrator** may see. An empty CA list
  means "none visible to this identity", not "none exist" — the tool
  descriptions say so.

## Tool → backend compatibility

| Tool | EJBCA endpoint | Method | Community | Notes |
|---|---|---|---|---|
| `get_backend_info` | `/v1/ca/status`, `/v1/certificate/status`, probe of `/v2/certificate/search` | GET, POST | Yes (status endpoints exist wherever the resource does) | The only version signal REST exposes is the `revision` string |
| `list_cas` | `/v1/ca` | GET | Yes | Visible-to-this-admin CAs only |
| `get_ca_details` | `/v1/ca` + `/v1/ca/{subject_dn}/certificate/download` | GET | Yes | Chain is parsed locally from the returned PEM |
| `search_certificates` | `/v1/certificate/search` | POST | Yes | v1 search has **no offset**: narrowing is the only paging |
| `get_certificate_details` | `/v1/certificate/search` (+ `/revocationstatus` when `issuer_dn` is given) | POST, GET | Yes | There is no "get certificate by serial" endpoint; the serial is resolved through search and then matched exactly against the parsed certificate |
| `get_certificate_status` | `/v1/certificate/{issuer_dn}/{serial}/revocationstatus` + search | GET, POST | Yes | Revocation and expiry are reported separately, each with its source |
| `list_expiring_certificates` | `/v1/certificate/expire` | GET | Yes | The only endpoint here with real offset paging |

Not implemented, deliberately: everything that writes
(`pkcs10enroll`, `enrollkeystore`, `certificaterequest`, `finalize`, `revoke`,
`createcrl`, `importcrl`), and everything that is Enterprise-only
(end-entity management, profile management, CA management, ConfigDump).

## Known limitations

- **The two endpoints encode certificates differently.** `/v1/certificate/search`
  returns the `certificate` field as base64 **of base64** of the DER — one
  decode leaves ASCII "MIID…" — while `/v1/certificate/expire` returns plain
  base64 DER, line-wrapped. Both say `"response_format": "DER"`. `certparse`
  accepts either.
- **The expiry endpoint uses a different response shape** from the search
  endpoints: rows live under `certificates_rest_response.certificates` and
  paging under `pagination_rest_response_component`, not at the top level. Its
  `number_of_results` reads **0 in a response that carries rows**, so it is
  ignored; `more_results` and `next_offset` behave and are what paging follows.
  That is why `list_expiring_certificates` reports `total` as this page's row
  count and says so in `notes` — EJBCA offers no trustworthy total here.
- **`/v1/certificate/search` does not page.** It takes
  `max_number_of_results` and returns `more_results: true` when it stopped
  early. That flag is surfaced as `truncated: true` plus a note; there is no way
  to fetch "the next page" other than narrowing the criteria. `/v2/…/search`
  adds pagination in later builds — `get_backend_info` reports whether this
  deployment has it, and adopting it is the obvious next change if so.
- **Search is a substring match.** `QUERY` matches username, subject DN and
  SAN. `get_certificate_details` therefore filters candidates by exact parsed
  serial rather than trusting a hit.
- **A serial is unique per issuer, not globally.** Without `issuer_dn`,
  `get_certificate_details` reports every match rather than picking one, and
  revocation status cannot be looked up at all.
- **EJBCA's expiry endpoint does not filter revoked certificates.** A row in
  `list_expiring_certificates` may already be revoked.
- **Broad searches time out rather than answer.** The certificate table can
  hold millions of rows, so `search_certificates` refuses to run without at
  least one criterion.

## If your Community build predates the REST subset (< 7.9.0.1)

`get_backend_info` will report both resources as unavailable with
`reason: "NotFound"`. In that case the supported path is the EJBCA CLI on the
CA host (`ejbca.sh ca listcas`, `ejbca.sh ra listendentities`, …), which is a
different transport with different security properties — allowlisted
subcommands, argument arrays, no shell interpolation, timeouts and output
caps — and is **not implemented here**. Upgrading Community to ≥ 7.9.0.1 (or
≥ 8.x) is the cheaper path; if it is not available, that adapter is the change
to make, behind the same tool surface.

## Verified findings (EJBCA CE 9.3.7, 2026-09-17)

Running against a live CA changed three things. All three were bugs that
fixtures alone could not have caught, because they are contract details the
published documentation does not state:

1. **Search results did not parse.** The double-base64 encoding above. Every
   search row came back with a `parse_error` instead of a certificate.
2. **v2 search was reported missing when it was present.** The capability probe
   sent `current_page: 0` (EJBCA requires > 0) and then an empty criteria list;
   EJBCA answers 400 to both. A 400 proves the endpoint exists — it parsed and
   rejected the probe — so the probe now reads `InvalidInput` as "present".
3. **Expiring certificates always came back empty.** The nested response shape
   above; the flat `{"certificates": [...]}` read yielded nothing.

Confirmed working as designed: the `revision` string, CA listing and chain
download, search filters, exact-serial resolution, revocation status,
row/byte truncation with paging, "no matches" as an empty successful answer,
and `NotFound` for an absent serial.

## Still unverified

- **Least-privilege access rules.** The live run used a Super Administrator
  identity. The view-only rule set in the README is from EJBCA's documentation
  and has not been exercised end to end; expect to adjust it.
- **Scale.** The lab CA holds three certificates. Row and byte truncation are
  covered by tests, but no query has met a real certificate table.
- **OAuth bearer authentication** (`EJBCA_OAUTH_TOKEN`) — the lab authenticates
  by client certificate only.
- **EJBCA 7.9.x–8.x.** Only 9.3.7 has been exercised. The endpoints used are
  the oldest and most stable part of the REST surface, but the two encoding
  quirks above are evidence that shapes do drift between builds.
