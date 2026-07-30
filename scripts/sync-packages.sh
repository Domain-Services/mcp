#!/usr/bin/env bash
# Download every dependency of every server and push to Artifactory PyPI.
# Needs: ARTIFACTORY_PYPI_URL (e.g. https://artifactory.local/artifactory/api/pypi/pypi-local)
#        ARTIFACTORY_USER / ARTIFACTORY_PASSWORD
set -euo pipefail

out=$(mktemp -d)

for server in */pyproject.toml; do
  dir=$(dirname "$server")
  extras=$(grep -q kerberos "$server" && echo "[kerberos,dev]" || echo "[dev]")
  pip download "./$dir$extras" -d "$out"
done

# twine skips packages Artifactory already has (--skip-existing) — every run is incremental.
pip install --quiet twine
twine upload --skip-existing \
  --repository-url "$ARTIFACTORY_PYPI_URL" \
  -u "$ARTIFACTORY_USER" -p "$ARTIFACTORY_PASSWORD" \
  "$out"/*

echo "pushed $(ls "$out" | wc -l) packages"
