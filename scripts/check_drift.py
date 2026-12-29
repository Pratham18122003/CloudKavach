"""Cross-platform non-interactive Terraform validation and drift detection runner."""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

DEFAULT_TF_DIR = Path(__file__).resolve().parents[1] / "infra" / "terraform"


def run_drift_check(
    *,
    tf_dir: Path = DEFAULT_TF_DIR,
    validate_only: bool = False,
    runner=subprocess.run,
) -> int:
    """Run fmt check, init, validate, and optional plan -detailed-exitcode without shell=True.

    Returns 0 when clean, 2 when drift is detected, or 1 on error.
    """
    terraform_bin = shutil.which("terraform")
    if not terraform_bin:
        print("error: terraform CLI not found on PATH", file=sys.stderr)
        return 1

    base = [terraform_bin, f"-chdir={tf_dir}"]
    steps = [
        [*base, "fmt", "-check", "-recursive", "-diff"],
        [*base, "init", "-backend=false", "-input=false", "-no-color"],
        [*base, "validate", "-no-color"],
    ]
    for cmd in steps:
        res = runner(cmd, shell=False, check=False)
        if res.returncode != 0:
            return 1

    if validate_only:
        return 0

    plan_res = runner(
        [*base, "plan", "-detailed-exitcode", "-input=false", "-lock=false", "-no-color"],
        shell=False,
        check=False,
    )
    if plan_res.returncode in (0, 2):
        return int(plan_res.returncode)
    return 1


def main() -> int:
    parser = argparse.ArgumentParser(description="CloudKavach Terraform drift checker")
    parser.add_argument("--tf-dir", type=Path, default=DEFAULT_TF_DIR)
    parser.add_argument("--validate-only", action="store_true")
    args = parser.parse_args()
    return run_drift_check(tf_dir=args.tf_dir, validate_only=args.validate_only)


if __name__ == "__main__":
    raise SystemExit(main())
