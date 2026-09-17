#!/usr/bin/env bash
# Destroy the disposable lab.
#
#   ./teardown.sh <aws-region>
#
# `terraform destroy` removes exactly the resources this lab's state file owns —
# the VPC, subnet, route table, internet gateway, security group, key pair and
# instance created by lab/terraform. It cannot touch anything that existed
# before, because nothing pre-existing is in that state.

set -euo pipefail

REGION="${1:-${AWS_REGION:-}}"
if [[ -z "$REGION" ]]; then
    echo "usage: $0 <aws-region>" >&2
    exit 64
fi

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE/terraform"

echo "==> Resources that will be destroyed:"
terraform state list

read -r -p "Destroy these? [yes/NO] " confirm
if [[ "$confirm" != "yes" ]]; then
    echo "aborted"
    exit 1
fi

# Same credential materialisation as bootstrap.sh — see the comment there.
eval "$(aws configure export-credentials --format env 2>/dev/null || true)"
export AWS_REGION="$REGION"
export AWS_DEFAULT_REGION="$REGION"

terraform destroy -input=false -auto-approve \
    -var "region=$REGION" \
    -var "allowed_ssh_cidr=127.0.0.1/32"

echo "==> Removing generated credentials and inventory"
rm -rf "$HERE/.generated" "$HERE/ansible/inventory.ini"
echo "==> Done. Nothing from this lab remains."
