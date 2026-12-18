"""List parent glob imports in Rust files, separating inline unit tests."""

import argparse
import re
from pathlib import Path


def imports(source: str):
    """Line-based inventory, not a Rust parser or feature evaluator."""
    test_indent = None
    pending = False
    for number, line in enumerate(source.splitlines(), 1):
        code = line.strip()
        if not code or code.startswith("//"):
            continue
        indent = len(line) - len(line.lstrip())
        if code.startswith("#["):
            pending |= code == "#[cfg(test)]"
            continue
        if pending and re.fullmatch(r"mod \w+\s*\{", code):
            test_indent = indent
        if re.fullmatch(r"use\s+super::\*;.*", code):
            yield number, "test" if pending or test_indent is not None else "other"
        if test_indent == indent and code.startswith("}"):
            test_indent = None
        pending = False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    root = parser.parse_args().directory
    files = sorted(root.rglob("*.rs"))
    if not files:
        parser.error("no Rust files found")
    counts = {"test": 0, "other": 0}
    for path in files:
        for line, group in imports(path.read_text(encoding="utf-8")):
            counts[group] += 1
            print(f"{path.relative_to(root)}:{line} {group}")
    print(f"files={len(files)} test={counts['test']} other={counts['other']}")


if __name__ == "__main__":
    main()
