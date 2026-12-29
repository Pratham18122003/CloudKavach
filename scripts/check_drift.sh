#!/usr/bin/env bash
set -euo pipefail

# Non-interactive Terraform formatting, validation, and drift detection check.
# Exit codes:
#   0 = no drift (or validate-only passed)
#   1 = formatting, validation, or terraform execution error
#   2 = infrastructure drift detected by terraform plan -detailed-exitcode

TF_DIR="${TF_DIR:-infra/terraform}"
VALIDATE_ONLY="${1:-}"

if ! command -v terraform >/dev/null 2>&1; then
  echo "error: terraform CLI not found on PATH" >&2
  exit 1
fi

echo "==> Running terraform fmt -check in ${TF_DIR}"
terraform -chdir="${TF_DIR}" fmt -check -recursive -diff

echo "==> Initializing Terraform (backend disabled, non-interactive)"
terraform -chdir="${TF_DIR}" init -backend=false -input=false -no-color >/dev/null

echo "==> Validating Terraform configuration"
terraform -chdir="${TF_DIR}" validate -no-color

if [[ "${VALIDATE_ONLY}" == "--validate-only" ]]; then
  echo "==> Validation passed (--validate-only mode; skipping remote AWS plan)"
  exit 0
fi

echo "==> Checking infrastructure drift with terraform plan -detailed-exitcode"
set +e
terraform -chdir="${TF_DIR}" plan -detailed-exitcode -input=false -lock=false -no-color
plan_exit=$?
set -e

case "${plan_exit}" in
  0)
    echo "==> No infrastructure drift detected."
    exit 0
    ;;
  2)
    echo "==> DRIFT DETECTED: live infrastructure differs from Terraform configuration." >&2
    exit 2
    ;;
  *)
    echo "==> Terraform plan failed with exit code ${plan_exit}." >&2
    exit 1
    ;;
esac
