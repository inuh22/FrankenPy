#!/usr/bin/env python3
# Adapted from paldom_python-skills/skills/python-packaging/scripts/check_wheel.py
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Paldom (see ../../../../LICENSES/MIT.txt and ../../../../NOTICE)
# FrankenPy modifications: Reset findings per main() call and standardized FrankenPy MIT header.
"""Verify built Python distribution artifacts (wheel + sdist) in a dist directory.

Applicability: Publishable Python libraries only — skip for deployed web apps
(`[tool.uv] package = false`).

Read-only: never modifies the project or the artifacts.

Checks:
  - dist dir contains at least one wheel (.whl) and one sdist (.tar.gz)
  - each wheel is a valid zip with exactly one *.dist-info holding
    METADATA, WHEEL, and RECORD
  - every py.typed found in the project source tree is present in each wheel
  - no test/doc/example directories leaked into the wheel as top-level packages
  - each sdist contains pyproject.toml and at least one .py file
  - every --expect PATH (repeatable, exact archive path) is present in each wheel

Output contract (machine-readable):
  failures ->  "ERROR <artifact>: <message>" on stderr, exit 1
  usage / IO problems -> "ERROR: <message>" on stderr, exit 2
  success  ->  "PASS: ..." summary on stdout, exit 0

Usage:
  python3 check_wheel.py [--project-root DIR] [--expect PATH]... [--no-sdist] [DIST_DIR]
"""

from __future__ import annotations

import argparse
import re
import sys
import tarfile
import zipfile
from pathlib import Path

LEAK_TOP_LEVELS = {
    "tests",
    "test",
    "testing",
    "docs",
    "doc",
    "examples",
    "example",
    "benchmarks",
    "scripts",
}
SOURCE_SKIP_DIRS = {
    ".git",
    ".hg",
    ".venv",
    "venv",
    ".env",
    "dist",
    "build",
    ".tox",
    ".nox",
    ".eggs",
    "__pycache__",
    "node_modules",
    ".mypy_cache",
    ".ruff_cache",
    ".pytest_cache",
    "tests",
    "test",
    "testing",
    "docs",
    "doc",
    "examples",
    "example",
    "benchmarks",
    "scripts",
    "site-packages",
}

errors: list[str] = []
infos: list[str] = []


def err(artifact: str, msg: str) -> None:
    errors.append(f"ERROR {artifact}: {msg}")


_MAX_ARCHIVE_MEMBERS = 50_000
_MAX_DECOMPRESSED_BYTES = 512 * 1024 * 1024  # 512 MiB cap against zip/tar bombs
_READ_CHUNK_BYTES = 65_536


class _BoundedStream:
    """Wrap a binary stream and raise ValueError if total decompressed bytes exceed limit."""

    def __init__(self, inner, limit: int) -> None:
        self._inner = inner
        self._limit = limit
        self._read = 0

    def read(self, size: int = -1) -> bytes:
        data = self._inner.read(size)
        self._read += len(data)
        if self._read > self._limit:
            raise ValueError(f"decompressed archive exceeds {self._limit} byte safety limit")
        return data

    def __getattr__(self, name: str):
        return getattr(self._inner, name)


def find_source_py_typed(root: Path) -> list[str]:
    """Return wheel-relative archive paths for every py.typed in the source tree."""
    found: list[str] = []
    for p in sorted(root.rglob("py.typed")):
        if not p.is_file() or p.is_symlink():
            continue
        rel = p.relative_to(root)
        if any(part in SOURCE_SKIP_DIRS for part in rel.parts):
            continue
        parts = rel.parts
        if parts and parts[0] == "src":
            parts = parts[1:]
        if parts:
            found.append("/".join(parts))
    return found


def wheel_top_levels(names: list[str]) -> list[str]:
    tops = set()
    for n in names:
        clean = re.sub(r"^(?:\./)+", "", n)
        first = clean.split("/", 1)[0]
        if first.endswith((".dist-info", ".data")) or not first:
            continue
        tops.add(first)
    return sorted(tops)


def check_wheel(path: Path, expected: list[str]) -> None:
    label = path.name
    try:
        with zipfile.ZipFile(path) as zf:
            infos_list = zf.infolist()
            if len(infos_list) > _MAX_ARCHIVE_MEMBERS:
                err(label, f"wheel exceeds {_MAX_ARCHIVE_MEMBERS} member safety limit")
                return
            total_bytes = 0
            names: list[str] = []
            for info in infos_list:
                names.append(info.filename)
                try:
                    with zf.open(info, "r") as zmember:
                        while True:
                            chunk = zmember.read(_READ_CHUNK_BYTES)
                            if not chunk:
                                break
                            total_bytes += len(chunk)
                            if total_bytes > _MAX_DECOMPRESSED_BYTES:
                                err(
                                    label,
                                    f"wheel decompressed size exceeds {_MAX_DECOMPRESSED_BYTES} byte safety limit (possible zip bomb)",
                                )
                                return
                except (zipfile.BadZipFile, RuntimeError):
                    err(label, f"corrupt zip member {info.filename!r}")
                    return
    except (zipfile.BadZipFile, OSError) as exc:
        err(label, f"not a valid zip/wheel: {exc}")
        return

    norm_names = [re.sub(r"^(?:\./)+", "", n) for n in names]
    dist_infos = sorted(
        {n.split("/", 1)[0] for n in norm_names if n.split("/", 1)[0].endswith(".dist-info")}
    )
    if len(dist_infos) != 1:
        err(label, f"expected exactly one *.dist-info directory, found {dist_infos or 'none'}")
    else:
        di = dist_infos[0]
        for required in ("METADATA", "WHEEL", "RECORD"):
            if f"{di}/{required}" not in norm_names:
                err(label, f"missing {di}/{required} — wheel is malformed and pip may reject it")

    tops = wheel_top_levels(norm_names)
    infos.append(f"INFO {label}: top-level entries: {', '.join(tops) if tops else '(none)'}")
    if not tops:
        err(label, "wheel contains no importable top-level package or module")
    for leak in sorted({t.lower() for t in tops} & LEAK_TOP_LEVELS):
        err(
            label,
            f"top-level {leak!r} leaked into the wheel — constrain package discovery (src layout or packages.find)",
        )
    if len(tops) > 1:
        infos.append(
            f"INFO {label}: {len(tops)} top-level entries — fine for setuptools/hatchling, unsupported by uv_build"
        )

    for exp in expected:
        if exp not in norm_names:
            err(label, f"expected file {exp!r} not found in wheel")


def check_sdist(path: Path) -> None:
    import gzip

    label = path.name
    names: list[str] = []
    try:
        with gzip.open(path, "rb") as gz:
            bounded = _BoundedStream(gz, _MAX_DECOMPRESSED_BYTES)
            with tarfile.open(fileobj=bounded, mode="r|") as tf:
                for member in tf:
                    names.append(member.name)
                    if len(names) > _MAX_ARCHIVE_MEMBERS:
                        err(label, f"sdist exceeds {_MAX_ARCHIVE_MEMBERS} member safety limit")
                        return
    except (tarfile.TarError, OSError, EOFError, ValueError) as exc:
        err(label, f"not a valid .tar.gz sdist: {exc}")
        return
    norm_names = [re.sub(r"^(?:\./)+", "", n) for n in names]
    has_pyproject = any(n.split("/")[1:] == ["pyproject.toml"] for n in norm_names if "/" in n)
    if not has_pyproject:
        err(label, "sdist has no <root>/pyproject.toml — cannot be built by PEP 517 frontends")
    if not any(n.endswith(".py") for n in norm_names):
        err(label, "sdist contains no .py files — source is missing from the artifact")


def main() -> int:
    errors.clear()
    infos.clear()
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument(
        "dist_dir",
        nargs="?",
        default="dist",
        help="directory containing built artifacts (default: dist)",
    )
    ap.add_argument(
        "--project-root",
        default=".",
        help="project root to scan for py.typed parity (default: cwd)",
    )
    ap.add_argument(
        "--expect",
        action="append",
        default=[],
        metavar="PATH",
        help="archive path that must exist in every wheel (repeatable), e.g. my_package/py.typed",
    )
    ap.add_argument(
        "--no-sdist", action="store_true", help="do not require an sdist (wheel-only builds)"
    )
    args = ap.parse_args()

    dist = Path(args.dist_dir)
    root = Path(args.project_root)
    if not dist.is_dir():
        print(f"ERROR: dist directory not found: {dist}", file=sys.stderr)
        return 2
    if not root.is_dir():
        print(f"ERROR: project root not found: {root}", file=sys.stderr)
        return 2

    wheels = sorted(p for p in dist.glob("*.whl") if p.is_file())
    sdists = sorted(p for p in dist.glob("*.tar.gz") if p.is_file())
    if not wheels:
        err(str(dist), "no *.whl found — run `uv build` first")
    if not sdists and not args.no_sdist:
        err(
            str(dist),
            "no *.tar.gz sdist found — `uv build` produces both; pass --no-sdist if intentional",
        )

    expected = list(args.expect) + find_source_py_typed(root)
    # de-duplicate, preserve order
    expected = list(dict.fromkeys(expected))

    for whl in wheels:
        check_wheel(whl, expected)
    for sd in sdists:
        check_sdist(sd)

    for line in infos:
        print(line)
    if errors:
        for line in errors:
            print(line, file=sys.stderr)
        print(f"FAIL: {len(errors)} error(s) across {len(wheels)} wheel(s), {len(sdists)} sdist(s)")
        return 1
    checked = ", ".join(p.name for p in wheels + sdists)
    print(
        f"PASS: verified {checked or 'nothing'}"
        + (f" (required in wheel: {', '.join(expected)})" if expected else "")
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
