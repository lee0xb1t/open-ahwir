#!/usr/bin/env python3
"""Host-side tests for the pure VMX logic.

The hypervisor crate targets x86_64-unknown-none and cannot use ``cargo test``.
This script copies the small host harness crate from ``tests/vmx-core-tests``
into a temporary directory, points its ``#[path]`` includes at the real VMX
source files, and runs ``cargo test`` for the host target.

Covers:
  exit_info.rs - VM-exit reason / qualification / interruption decoding
  ept/types.rs - EPT paging-entry and EPTP bit encodings

EPT hook state/detour/ldisasm/breakpoint-wait logic is covered separately by
``tests/test-ept-core.py``.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Run the VMX host-side tests.")
    parser.add_argument(
        "--keep-temp",
        action="store_true",
        help="keep the generated crate for inspection instead of deleting it",
    )
    parser.add_argument(
        "--output-directory",
        default="",
        help="reuse a fixed directory instead of a fresh one under %%TEMP%%",
    )
    args = parser.parse_args(argv)

    source = REPO_ROOT / "tests" / "vmx-core-tests"
    if not (source / "Cargo.toml").is_file():
        print(f"Missing harness crate: {source}", file=sys.stderr)
        return 1

    if args.output_directory.strip():
        temp = Path(args.output_directory)
        if not temp.is_absolute():
            temp = REPO_ROOT / temp
        keep_temp = True
    else:
        temp = Path(tempfile.mkdtemp(prefix="noumen-vmx-core-"))
        keep_temp = args.keep_temp

    try:
        crate_dir = temp / "crate"
        shutil.copytree(source, crate_dir, dirs_exist_ok=True)

        lib = crate_dir / "src" / "lib.rs"
        source_prefix = "../../../src/"
        repo_prefix = f"{REPO_ROOT.as_posix()}/src/"
        lib.write_text(
            lib.read_text(encoding="utf-8").replace(source_prefix, repo_prefix),
            encoding="utf-8",
        )

        cargo = shutil.which("cargo")
        if cargo is None:
            print("cargo was not found in PATH", file=sys.stderr)
            return 1

        env = os.environ.copy()
        env["CARGO_TARGET_DIR"] = str(temp / "target")

        offline = subprocess.run(
            [cargo, "test", "--offline"],
            cwd=str(crate_dir),
            env=env,
            check=False,
            capture_output=True,
            text=True,
        )
        if offline.stdout:
            print(offline.stdout, end="")
        if offline.stderr:
            print(offline.stderr, end="", file=sys.stderr)

        if offline.returncode != 0:
            stderr = offline.stderr.lower()
            needs_registry = any(
                marker in stderr
                for marker in (
                    "no matching package",
                    "failed to download",
                    "attempting to make an http request",
                    "offline mode",
                    "no such host",
                )
            )
            if not needs_registry:
                return offline.returncode

            print("offline dependency resolution failed; retrying with registry access")
            online = subprocess.run(
                [cargo, "test"],
                cwd=str(crate_dir),
                env=env,
                check=False,
            )
            return online.returncode
        return offline.returncode
    except OSError as error:
        print(f"failed to run the VMX core tests: {error}", file=sys.stderr)
        return 1
    finally:
        if not keep_temp:
            shutil.rmtree(temp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
