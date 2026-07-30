#!/usr/bin/env bash
# End-to-end test against a real Keycloak container over TLS, a real local git
# origin, and a fake Bitbucket Server API (started in-process by test_e2e.py).
#
#   ./tests/e2e/run_e2e.sh          # full run: start Keycloak, seed, test, tear down
#   KEEP=1 ./tests/e2e/run_e2e.sh   # leave the container running afterwards
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK="${E2E_WORK:-$HERE/.work}"
PORT="${E2E_PORT:-18443}"
KC="https://localhost:$PORT"
# Upstream Keycloak is the test target. Override for a different version:
#   E2E_IMAGE=quay.io/keycloak/keycloak:26.7 ./tests/e2e/run_e2e.sh
IMAGE="${E2E_IMAGE:-quay.io/keycloak/keycloak:26.6}"
NAME=kc-e2e

export E2E_WORK="$WORK"
export E2E_KEYCLOAK_URL="$KC"
# Persistent provider cache: survives $WORK being wiped, so the keycloak
# provider is downloaded once instead of once per resource directory per run.
export TF_PLUGIN_CACHE_DIR="${TF_PLUGIN_CACHE_DIR:-$HERE/.tfcache}"
mkdir -p "$TF_PLUGIN_CACHE_DIR"

cleanup() { [[ "${KEEP:-0}" == "1" ]] || docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

rm -rf "$WORK"; mkdir -p "$WORK/kc/certs"

echo "==> self-signed cert"
openssl req -x509 -nodes -newkey rsa:2048 -days 2 \
  -keyout "$WORK/kc/certs/tls.key" -out "$WORK/kc/certs/tls.crt" \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" 2>/dev/null
chmod 644 "$WORK"/kc/certs/*

echo "==> starting $IMAGE on $KC"
docker rm -f "$NAME" >/dev/null 2>&1 || true
# tmpfs: keeps the run off the docker VM disk, which is usually the thing that's full.
docker run -d --name "$NAME" -p "$PORT:8443" \
  --tmpfs /tmp:rw,size=512m --tmpfs /opt/keycloak/data:rw,size=512m \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
  -v "$WORK/kc/certs:/etc/x509/https:ro" "$IMAGE" start-dev \
  --features=organization,admin-fine-grained-authz:v1 \
  --https-certificate-file=/etc/x509/https/tls.crt \
  --https-certificate-key-file=/etc/x509/https/tls.key >/dev/null

for i in $(seq 1 60); do
  curl -sk "$KC/realms/master" >/dev/null 2>&1 && break
  [[ $i == 60 ]] && { docker logs "$NAME" | tail -20; echo "Keycloak did not start"; exit 1; }
  sleep 2
done
echo "    up"

# Record what we actually tested against, so "tested against 26.6" is a checked
# fact rather than an assumption about which image happened to be pulled.
KC_VERSION=$(curl -sk -H "Authorization: Bearer $(curl -sk -d 'client_id=admin-cli&username=admin&password=admin&grant_type=password' \
  "$KC/realms/master/protocol/openid-connect/token" | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')" \
  "$KC/admin/serverinfo" | python3 -c 'import sys,json;print(json.load(sys.stdin)["systemInfo"]["version"])' 2>/dev/null || echo unknown)
export E2E_KC_VERSION="$KC_VERSION"
export E2E_KC_IMAGE="$IMAGE"
echo "    server version: $KC_VERSION   (image: $IMAGE)"

echo "==> seeding realm, clients, service account"
TOK=$(curl -sk -d "client_id=admin-cli&username=admin&password=admin&grant_type=password" \
  "$KC/realms/master/protocol/openid-connect/token" | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')
A="Authorization: Bearer $TOK"; J="Content-Type: application/json"
post(){ curl -sk -o /dev/null -X POST -H "$A" -H "$J" -d "$2" "$KC/admin/realms/$1"; }
post ""                '{"realm":"corp","enabled":true,"organizationsEnabled":true,"eventsEnabled":true,"adminEventsEnabled":true,"eventsListeners":["jboss-logging"]}'
post "corp/clients"    '{"clientId":"payments-api","enabled":true,"protocol":"openid-connect","publicClient":false,"redirectUris":["https://app.example.com/cb"],"serviceAccountsEnabled":true}'
post "corp/clients"    '{"clientId":"legacy-portal","enabled":true}'
post "corp/roles"      '{"name":"corp-admin"}'
post "corp/groups"     '{"name":"engineering"}'
post "corp/users"      '{"username":"alice","email":"alice@example.com","enabled":true}'
CID=$(curl -sk -H "$A" "$KC/admin/realms/corp/clients?clientId=payments-api" | python3 -c 'import sys,json;print(json.load(sys.stdin)[0]["id"])')
post "corp/clients/$CID/roles" '{"name":"payments.read"}'
post "corp/identity-provider/instances" '{"alias":"corp-idp","providerId":"oidc","enabled":true,"config":{"clientId":"x","clientSecret":"y","authorizationUrl":"https://idp.example.com/auth","tokenUrl":"https://idp.example.com/token"}}'
post "corp/identity-provider/instances/corp-idp/mappers" '{"name":"corp-idp-map","identityProviderAlias":"corp-idp","identityProviderMapper":"oidc-hardcoded-role-idp-mapper","config":{"role":"corp-admin"}}'
post "corp/clients/$CID/protocol-mappers/models" '{"name":"e2e-audience","protocol":"openid-connect","protocolMapper":"oidc-audience-mapper","config":{"included.client.audience":"payments-api","access.token.claim":"true"}}'
post "master/clients"  '{"clientId":"mcp-readonly","enabled":true,"publicClient":false,"secret":"e2e-secret","serviceAccountsEnabled":true,"standardFlowEnabled":false}'

# --- fixtures for the catalog sweep: one resolvable instance of everything ---
post "corp/users" '{"username":"bob","email":"bob@acme.example.com","enabled":true}'
BOB=$(curl -sk -H "$A" "$KC/admin/realms/corp/users?username=bob" | python3 -c 'import sys,json;print(json.load(sys.stdin)[0]["id"])')
post "corp/organizations" '{"name":"acme","alias":"acme","enabled":true,"domains":[{"name":"acme.example.com","verified":true}]}'
OID=$(curl -sk -H "$A" "$KC/admin/realms/corp/organizations" | python3 -c 'import sys,json;print(json.load(sys.stdin)[0]["id"])')
# These two take a bare JSON string body, not text/plain (415 otherwise).
post "corp/organizations/$OID/members" "\"$BOB\""
post "corp/organizations/$OID/identity-providers" '"corp-idp"'
curl -sk -o /dev/null -X PUT -H "$A" -H "Content-Type: text/plain" -d "Welcome" \
  "$KC/admin/realms/corp/localization/en/e2eGreeting"
# A configurable execution + its config resolves the authentication config endpoints.
EX=$(curl -sk -H "$A" "$KC/admin/realms/corp/authentication/flows/browser/executions" \
  | python3 -c "import sys,json;print([e['id'] for e in json.load(sys.stdin) if e.get('providerId')=='identity-provider-redirector'][0])")
post "corp/authentication/executions/$EX/config" '{"alias":"e2e-cfg","config":{"defaultProvider":"corp-idp"}}'
# A composite on payments-api (the client the sweep resolves) so the
# role-composite endpoints have something to return.
COMP=$(curl -sk -H "$A" "$KC/admin/realms/corp/clients/$CID/roles" | python3 -c 'import sys,json;d=json.load(sys.stdin);print(json.dumps([{"id":d[0]["id"],"name":d[0]["name"]}]))')
post "corp/roles/corp-admin/composites" "$COMP"

# A SEPARATE account for the write-gate suite. mcp-readonly must stay read-only:
# the whole read suite is a proof that it needs no write permission.
post "master/clients"  '{"clientId":"mcp-writer","enabled":true,"publicClient":false,"secret":"e2e-writer-secret","serviceAccountsEnabled":true,"standardFlowEnabled":false}'
WSA=$(curl -sk -H "$A" "$KC/admin/realms/master/clients?clientId=mcp-writer" | python3 -c 'import sys,json;print(json.load(sys.stdin)[0]["id"])')
WUID=$(curl -sk -H "$A" "$KC/admin/realms/master/clients/$WSA/service-account-user" | python3 -c 'import sys,json;print(json.load(sys.stdin)["id"])')
# admin role on master: the writer needs to create and delete whole realms.
ADMIN_ROLE=$(curl -sk -H "$A" "$KC/admin/realms/master/roles/admin" | python3 -c 'import sys,json;d=json.load(sys.stdin);print(json.dumps([{"id":d["id"],"name":d["name"]}]))')
curl -sk -o /dev/null -X POST -H "$A" -H "$J" -d "$ADMIN_ROLE" \
  "$KC/admin/realms/master/users/$WUID/role-mappings/realm"

# view-* and query-* only (incl. view-events for admin-event forensics), on both <realm>-realm clients. No manage-* anywhere: the server
# must work with a strictly read-only service account.
SA=$(curl -sk -H "$A" "$KC/admin/realms/master/clients?clientId=mcp-readonly" | python3 -c 'import sys,json;print(json.load(sys.stdin)[0]["id"])')
SAUID=$(curl -sk -H "$A" "$KC/admin/realms/master/clients/$SA/service-account-user" | python3 -c 'import sys,json;print(json.load(sys.stdin)["id"])')
for RC in master-realm corp-realm; do
  RCID=$(curl -sk -H "$A" "$KC/admin/realms/master/clients?clientId=$RC" | python3 -c 'import sys,json;d=json.load(sys.stdin);print(d[0]["id"] if d else "")')
  ROLES=$(curl -sk -H "$A" "$KC/admin/realms/master/clients/$RCID/roles" | python3 -c '
import sys,json
want={"view-realm","view-clients","view-users","view-identity-providers","view-events",
      "view-authorization","query-clients","query-groups","query-realms","query-users"}
print(json.dumps([{"id":r["id"],"name":r["name"]} for r in json.load(sys.stdin) if r["name"] in want]))')
  curl -sk -o /dev/null -X POST -H "$A" -H "$J" -d "$ROLES" \
    "$KC/admin/realms/master/users/$SAUID/role-mappings/clients/$RCID"
done

echo "==> seeding terraform git origin"
git init --bare -q "$WORK/tf-origin"
# A real Bitbucket repo has HEAD set; a fresh bare repo points at master.
git --git-dir="$WORK/tf-origin" symbolic-ref HEAD refs/heads/main
git init -q "$WORK/tf-seed"
mkdir -p "$WORK/tf-seed/templates" "$WORK/tf-seed/clients"

# The shipped reference templates ARE the fixtures: whatever we hand people has
# to survive render -> PR -> terraform apply in this suite.
cp "$HERE/../../examples/terraform-templates/"*.tf.tmpl "$WORK/tf-seed/templates/"

printf 'resource "keycloak_openid_client" "payments-api" {\n  realm_id  = "corp"\n}\n'   > "$WORK/tf-seed/clients/payments-api.tf"
printf 'resource "keycloak_openid_client" "never-applied" {\n  realm_id  = "corp"\n}\n' > "$WORK/tf-seed/clients/never-applied.tf"
git -C "$WORK/tf-seed" add -A
git -C "$WORK/tf-seed" -c user.email=e2e@test -c user.name=e2e commit -qm "seed"
git -C "$WORK/tf-seed" branch -M main
git -C "$WORK/tf-seed" push -q "$WORK/tf-origin" main

echo "==> running read + PR tests (write gates closed)"
read_status=0
python3 "$HERE/test_e2e.py" || read_status=$?

echo
echo "==> running write-gate tests (all gates open, separate writer account)"
write_status=0
python3 "$HERE/test_writes.py" || write_status=$?

echo
echo "==> running gate-profile tests (values-writes-runtime.yaml)"
profile_status=0
python3 "$HERE/test_gate_profile.py" || profile_status=$?

echo
echo "==> summary: read=$read_status writes=$write_status profile=$profile_status"
exit $(( read_status | write_status | profile_status ))
