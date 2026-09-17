#!/usr/bin/env bash
# Run the live AWS integration suite and collect the evidence for the report.
#
#   source lab/.generated/lab.env
#   tests/integration/run_integration.sh
#
# Produces, under lab/.generated/:
#   baseline-before.txt   independently collected state, before any MCP call
#   integration.log       the full pytest run
#   baseline-after.txt    the same state, after
#   audit.jsonl           one line per tool call the MCP served

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="${NGINX_MCP_INVENTORY%/*}"

for required in NGINX_MCP_INTEGRATION NGINX_MCP_INVENTORY NGINX_MCP_LAB_PUBLIC_IP \
                NGINX_MCP_LAB_BOOTSTRAP_KEY; do
    if [[ -z "${!required:-}" ]]; then
        echo "$required is not set. Run: source lab/.generated/lab.env" >&2
        exit 64
    fi
done

baseline() {
    ssh -i "$NGINX_MCP_LAB_BOOTSTRAP_KEY" \
        -o StrictHostKeyChecking=accept-new -o BatchMode=yes \
        "ubuntu@$NGINX_MCP_LAB_PUBLIC_IP" '
        echo "=== nginx -v"; /usr/sbin/nginx -v 2>&1
        echo "=== service"; systemctl show nginx --property=ActiveState,SubState,MainPID,ExecMainStartTimestamp
        echo "=== sockets"; sudo ss -lntupH | grep nginx || true
        echo "=== config hashes"; sudo sha256sum /etc/nginx/nginx.conf /etc/nginx/conf.d/lab-fixtures.conf
        echo "=== nginx -t"; sudo /usr/sbin/nginx -t 2>&1
        echo "=== vhost names"; sudo /usr/sbin/nginx -T 2>/dev/null | grep -E "^\s*server_name" | sort -u
        echo "=== upstreams"; sudo /usr/sbin/nginx -T 2>/dev/null | grep -A3 "^\s*upstream"
        echo "=== cert"; sudo openssl x509 -in /etc/nginx/ssl/lab.pem -noout -subject -enddate -fingerprint -sha256
        echo "=== 502 count in access log"; sudo grep -c " 502 " /var/log/nginx/access.log || true
        echo "=== connection refused count"; sudo grep -c "Connection refused" /var/log/nginx/error.log || true
        echo "=== permissions"; sudo stat -c "%n %U %G %a" /etc/nginx/nginx.conf /etc/nginx/ssl/lab.key /etc/nginx/ssl/lab.pem
    '
}

echo "==> Collecting the independent baseline (not via the MCP)"
baseline > "$OUT/baseline-before.txt"
echo "    $OUT/baseline-before.txt"

echo "==> Running the live scenarios through a real MCP client"
cd "$REPO_ROOT"
set +e
pytest -m integration tests/integration/ -v --tb=short 2>&1 | tee "$OUT/integration.log"
STATUS=${PIPESTATUS[0]}
set -e

echo "==> Collecting the baseline again"
baseline > "$OUT/baseline-after.txt"

echo "==> Comparing (configuration, service state and process identity must be identical)"
if diff -u "$OUT/baseline-before.txt" "$OUT/baseline-after.txt" \
     | grep -vE "^[+-]=== (502 count|connection refused|sockets)" \
     | grep -qE "^[+-][^+-]"; then
    echo "    CHANGED — inspect the diff:"
    diff -u "$OUT/baseline-before.txt" "$OUT/baseline-after.txt" || true
else
    echo "    unchanged apart from expected log growth"
fi

echo
echo "==> Audit lines written by the MCP: $(wc -l < "${NGINX_MCP_AUDIT_LOG_PATH:-/dev/null}" 2>/dev/null || echo 0)"
echo "==> pytest exit status: $STATUS"
exit "$STATUS"
