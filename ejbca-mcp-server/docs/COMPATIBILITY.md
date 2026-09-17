# EJBCA compatibility: which interface, and what it can and cannot do

## The target

**EJBCA Community.** Not Enterprise. That rules out a large part of what EJBCA
documentation describes, and it is the first thing to get right.

Nothing in this repository (config, CI, Helm values, environment) names an
EJBCA instance, version or deployment method, so **the installed version was
not determinable from the repository**. Rather than assume one, the server
detects it at runtime: `get_backend_info` calls EJBCA's own
`/v1/ca/status` and `/v1/certificate/status`, reports the build string EJBCA
returns, and reports per-resource availability. Every tool maps a missing
endpoint to `Unsupported` in `errors[]` instead of inventing a result.

**What still needs live verification** is listed at the bottom of this file.

## Interfaces considered

| Interface | Community? | Verdict |
|---|---|---|
| **REST** (`/ejbca/ejbca-rest-api`) | Partly — a subset since **7.9.0.1**: the CA resource and the certificate resource, which includes search, expiry and revocation status | **Selected.** JSON over mutually-authenticated HTTPS; no shell access to the CA host; the exact operations this server needs are in the Community subset |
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
- **`total_certs` in the expiry response** is EJBCA's count for the window; it
  is what `list_expiring_certificates` reports as the envelope's `total`, and
  is the only honest total this API gives.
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

## Live verification still required

Everything below was built against the published EJBCA REST contract and
verified with fixtures, not against a live CA:

1. The exact `revision` string EJBCA returns, and therefore the reported version.
2. Field names in `/v1/ca` and search responses (`subject_dn`, `issuer_dn`,
   `certificate`, `more_results`, `pagination.total_certs`) — snake_case is
   assumed throughout, matching the published SDK and docs.
3. `/v1/certificate/expire`'s pagination block on the target build (it has
   changed shape historically; see ECA-7159 for a clustered-offset bug).
4. Whether the target build serves `/v2/certificate/search`.
5. That the read-only administrator's access rules are sufficient for every
   endpoint above and insufficient for everything else.
