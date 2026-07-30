#!/usr/bin/env bash
# INSIDE (on-prem side): push the carried tarball to Artifactory PyPI.
#   ARTIFACTORY_PYPI_URL=https://artifactory.local/artifactory/api/pypi/pypi-local \
#   ARTIFACTORY_USER=... ARTIFACTORY_PASSWORD=... ./push-packages.sh mcp-wheels.tar.gz
set -euo pipefail

tar xzf "${1:-mcp-wheels.tar.gz}"
pip install --quiet twine 2>/dev/null || true   # twine should already be in the internal mirror
twine upload --skip-existing \
  --repository-url "$ARTIFACTORY_PYPI_URL" \
  -u "$ARTIFACTORY_USER" -p "$ARTIFACTORY_PASSWORD" \
  wheels/*
echo "pushed $(ls wheels | wc -l) packages"
