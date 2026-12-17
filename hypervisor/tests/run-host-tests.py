#!/usr/bin/env python3
"""Run the complete host-side regression baseline.

This is the single entry point for the logic-level test suites:
  * EPT core logic
  * VMX host harness
  * SVM host harness
  * MEM pattern logic
  * KernelArgs/ABI/init arithmetic contracts
  * uapp host library tests (memory layout and other pure helpers)

Hardware/runtime tests are intentionally not part of this script; use
`loader/windows/um/test_runner` in a virtualization-capable environment.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent
UAPP_DIR = REPO_ROOT.parent / "loader" / "windows" / "um" / "uapp"

SCRIPTS = [
    ("H01 EPT core", "test-ept-core.py"),
    ("H02 VMX core", "test-vmx-core.py"),
    ("H03 SVM core", "test-svm-core.py"),
    ("H04 MEM core", "test-mem-core.py"),
    ("H05/H07 contracts", "test-contract-core.py"),
]


def run_script(label: str, script: Path) -> bool:
    print(f"\n=== {label}: {script.name} ===", flush=True)
    result = subprocess.run(
        [sys.executable, str(script)],
        cwd=str(REPO_ROOT),
        check=False,
    )
    print(f"--- {label}: exit={result.returncode}", flush=True)
    return result.returncode == 0


def run_uapp_lib_tests() -> bool:
    print("\n=== H06/uapp host library tests ===", flush=True)
    cargo = shutil.which("cargo")
    if cargo is None:
        print("cargo was not found in PATH", file=sys.stderr)
        return False

    env = os.environ.copy()
    result = subprocess.run(
        [cargo, "test", "--offline", "--lib"],
        cwd=str(UAPP_DIR),
        env=env,
        check=False,
    )
    print(f"--- uapp lib tests: exit={result.returncode}", flush=True)
    return result.returncode == 0


def main() -> int:
    results: list[tuple[str, bool]] = []

    for label, name in SCRIPTS:
        results.append((label, run_script(label, REPO_ROOT / "tests" / name)))

    results.append(("H06 uapp lib", run_uapp_lib_tests()))

    print("\n=== host regression summary ===", flush=True)
    failed = 0
    for label, ok in results:
        print(f"{'PASS' if ok else 'FAIL'}  {label}")
        if not ok:
            failed += 1

    print(f"\n{len(results) - failed}/{len(results)} suites passed", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
