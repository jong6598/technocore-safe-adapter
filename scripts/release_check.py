#!/usr/bin/env python3
"""Fail closed when a public release tree contains private/runtime material."""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKIP_PARTS = {".git", ".venv", "__pycache__", ".pytest_cache"}
FORBIDDEN_PARTS = {"private", "artifacts", "logs"}
FORBIDDEN_NAMES = {"identity.json", ".env", ".env.local", ".env.production"}
TEXT_EXTENSIONS = {"", ".py", ".md", ".json", ".toml", ".lock", ".txt", ".yaml", ".yml"}

# Assemble sensitive markers so this scanner does not match its own source.
FORBIDDEN_TEXT = [
    "/Users/" + "kimjonghyeon",
    "BEGIN " + "PRIVATE KEY",
    "BEGIN ENCRYPTED " + "PRIVATE KEY",
    "@" + "jh6598",
    "@" + "jh_6598",
]
TOKEN_PATTERNS = [
    re.compile(r"gh[pousr]_[A-Za-z0-9_]{30,}"),
    re.compile(r"sk-[A-Za-z0-9_-]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
]


def main() -> int:
    failures: list[str] = []
    for path in sorted(ROOT.rglob("*")):
        rel = path.relative_to(ROOT)
        if any(part in SKIP_PARTS for part in rel.parts):
            continue
        if path.is_dir():
            if any(part in FORBIDDEN_PARTS for part in rel.parts):
                failures.append(f"forbidden runtime directory: {rel}")
            continue
        if path.name in FORBIDDEN_NAMES:
            failures.append(f"forbidden file: {rel}")
        if path.suffix.lower() not in TEXT_EXTENSIONS:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for marker in FORBIDDEN_TEXT:
            if marker in text:
                failures.append(f"private marker in {rel}")
        for pattern in TOKEN_PATTERNS:
            if pattern.search(text):
                failures.append(f"credential-like token in {rel}")
    if failures:
        print("PUBLIC RELEASE CHECK FAILED", file=sys.stderr)
        for failure in sorted(set(failures)):
            print(f"- {failure}", file=sys.stderr)
        return 1
    print("PASS: no forbidden runtime paths, personal paths, private-key PEM blocks, or common token patterns")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
