#!/usr/bin/env python3
"""Host-side tests for KernelArgs, ABI layout, and init arithmetic.

Covers the H05/H07 host baseline:
  * KernelArgs v4 size/offset/version checks;
  * validation of invalid initialization inputs;
  * allocation arithmetic used by the page-pool bump allocator;
  * failure paths that must not advance the allocation cursor.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    source = REPO_ROOT / "tests" / "contract-core-tests"
    if not (source / "Cargo.toml").is_file():
        print(f"Missing harness crate: {source}", file=sys.stderr)
        return 1

    temp = Path(tempfile.mkdtemp(prefix="noumen-contract-core-"))
    try:
        crate_dir = temp / "crate"
        shutil.copytree(source, crate_dir, dirs_exist_ok=True)

        lib = crate_dir / "src" / "lib.rs"
        repo_prefix = f"{REPO_ROOT.as_posix()}/src/"
        lib.write_text(
            lib.read_text(encoding="utf-8").replace("../../../src/", repo_prefix),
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
            encoding="utf-8",
            errors="replace",
        )
        if offline.stdout:
            print(offline.stdout, end="")
        if offline.stderr:
            print(offline.stderr, end="", file=sys.stderr)

        if offline.returncode == 0:
            return 0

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
    except OSError as error:
        print(f"failed to run contract tests: {error}", file=sys.stderr)
        return 1
    finally:
        shutil.rmtree(temp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
