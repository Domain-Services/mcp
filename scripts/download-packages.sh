#!/usr/bin/env bash
# OUTSIDE (internet side): download every dependency of every server into one
# tarball you carry across the air gap. Run from the repo root.
set -euo pipefail

out=wheels
rm -rf "$out" && mkdir "$out"

for server in */pyproject.toml; do
  dir=$(dirname "$server")
  extras=$(grep -q kerberos "$server" && echo "[kerberos,dev]" || echo "[dev]")
  pip download "./$dir$extras" -d "$out"
done

tar czf mcp-wheels.tar.gz "$out"
echo "$(ls "$out" | wc -l) packages -> mcp-wheels.tar.gz ($(du -h mcp-wheels.tar.gz | cut -f1))"
