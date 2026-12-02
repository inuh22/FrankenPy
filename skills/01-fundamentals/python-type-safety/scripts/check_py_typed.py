#!/usr/bin/env python3
# Adapted from paldom_python-skills/skills/python-typing/scripts/check_py_typed.py
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Paldom (see ../../../../LICENSES/MIT.txt and ../../../../NOTICE)
# FrankenPy modifications: Added package-name path-traversal validation, reset failure
# counter per main() call, and verified read-only Python 3.11+ compatibility.
"""Verify a PEP 561 py.typed marker exists in the source package AND in built artifacts.

Applicability: Publishable Python libraries only — skip for deployed web apps
(`[tool.uv] package = false`).

Read-only: this script never creates, modifies, or deletes anything. Build the
artifacts first (`uv build` or `python -m build`), then run:

    python3 check_py_typed.py [--package NAME] [--root DIR] [--dist DIR] [--source-only]

Checks performed:
  1. source  — <root>/src/<pkg>/py.typed or <root>/<pkg>/py.typed exists
  2. wheel   — newest *.whl in <dist> contains <pkg>/py.typed
  3. sdist   — newest *.tar.gz in <dist> contains .../<pkg>/py.typed

Output: one `OK`/`ERROR`/`WARN <check>: <detail>` line per check.
Exit codes: 0 = all checks passed, 1 = at least one ERROR, 2 = usage error.
"""

from __future__ import annotations

import argparse
import re
import sys
import tarfile
import zipfile
from pathlib import Path

SKIP_DIRS = {
    "tests",
    "test",
    "docs",
    "doc",
    "examples",
    "scripts",
    "tools",
    "build",
    "dist",
    "site-packages",
    "node_modules",
    "__pycache__",
}

VALID_PKG_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:[./][A-Za-z_][A-Za-z0-9_]*)*$")

failures = 0


def report(status: str, check: str, detail: str) -> None:
    global failures
    if status == "ERROR":
        failures += 1
    print(f"{status} {check}: {detail}")


def _namespace_subpackages(child: Path, base: Path) -> list[tuple[Path, str]]:
    """Return PEP 420 leaf subpackages (where PEP 561 places py.typed) under a namespace root."""
    # If direct .py/.pyi/py.typed files exist in child itself, treat child as a PEP 420 package.
    if any(
        p.is_file() and (p.name == "py.typed" or p.suffix in (".py", ".pyi"))
        for p in child.iterdir()
    ):
        return [(child, child.relative_to(base).as_posix())]
    found: list[tuple[Path, str]] = []
    for sub in sorted(child.iterdir()):
        if not sub.is_dir() or sub.name in SKIP_DIRS or sub.name.startswith("."):
            continue
        if (sub / "__init__.py").is_file():
            found.append((sub, sub.relative_to(base).as_posix()))
        else:
            found.extend(_namespace_subpackages(sub, base))
    return found


def candidate_packages(root: Path) -> list[tuple[Path, str]]:
    """Import packages under <root>/src/ (preferred) or <root>/, supporting PEP 420 namespaces."""
    for base in (root / "src", root):
        if not base.is_dir():
            continue
        regular: list[tuple[Path, str]] = []
        namespaces: list[tuple[Path, str]] = []
        for child in sorted(base.iterdir()):
            if (
                child.is_dir()
                and child.name not in SKIP_DIRS
                and not child.name.startswith(".")
            ):
                if (child / "__init__.py").is_file():
                    regular.append((child, child.name))
                else:
                    namespaces.extend(_namespace_subpackages(child, base))
        found = regular or namespaces
        if found:
            return found  # src layout wins; don't mix in flat-layout lookalikes
    return []


def locate_package(root: Path, name: str | None) -> tuple[Path, str] | None:
    if name:
        if not VALID_PKG_RE.fullmatch(name):
            report(
                "ERROR",
                "source",
                f"invalid Python import package name {name!r}",
            )
            return None
        rel_pkg = name.replace(".", "/")
        for base in (root / "src", root):
            pkg = base / rel_pkg
            if (pkg / "__init__.py").is_file() or (
                pkg.is_dir() and bool(_namespace_subpackages(pkg, base))
            ):
                return pkg, rel_pkg
        report(
            "ERROR",
            "source",
            f"package {name!r} not found under {root}/src or {root} (no __init__.py or PEP 420 files)",
        )
        return None
    candidates = candidate_packages(root)
    if not candidates:
        report("ERROR", "source", f"no import package found under {root} — pass --package NAME")
        return None
    if len(candidates) > 1:
        names = ", ".join(rel for _, rel in candidates)
        report("ERROR", "source", f"multiple packages found ({names}) — pass --package NAME")
        return None
    return candidates[0]


def newest(dist: Path, pattern: str) -> Path | None:
    timed: list[tuple[float, Path]] = []
    for p in dist.glob(pattern):
        try:
            if p.is_file():
                timed.append((p.stat().st_mtime, p))
        except OSError:
            continue
    if not timed:
        return None
    timed.sort(key=lambda item: (item[0], item[1].name))
    return timed[-1][1]


def contains_marker(members: list[str], pkg: str, *, is_wheel: bool = False) -> bool:
    norm = [re.sub(r"^(?:\./)+", "", m) for m in members]
    pkg_parts = pkg.split("/")
    if is_wheel:
        return f"{pkg}/py.typed" in norm
    for m in norm:
        parts = m.split("/")
        if len(parts) == 2 + len(pkg_parts) and parts[1:] == [*pkg_parts, "py.typed"]:
            return True
        if len(parts) == 3 + len(pkg_parts) and parts[1:] == ["src", *pkg_parts, "py.typed"]:
            return True
    return False


def check_wheel(dist: Path, pkg: str) -> None:
    whl = newest(dist, "*.whl")
    if whl is None:
        report(
            "ERROR", "wheel", f"no *.whl in {dist} — run `uv build` (or `python -m build`) first"
        )
        return
    try:
        with zipfile.ZipFile(whl) as zf:
            members = zf.namelist()
    except (OSError, zipfile.BadZipFile) as exc:
        report("ERROR", "wheel", f"cannot read {whl.name}: {exc}")
        return
    if contains_marker(members, pkg, is_wheel=True):
        report("OK", "wheel", f"{whl.name} contains {pkg}/py.typed")
    else:
        report(
            "ERROR",
            "wheel",
            f"{whl.name} is missing {pkg}/py.typed — configure the build backend "
            "to include it (e.g. setuptools [tool.setuptools.package-data]) and rebuild",
        )


def check_sdist(dist: Path, pkg: str) -> None:
    sdist = newest(dist, "*.tar.gz")
    if sdist is None:
        report(
            "WARN",
            "sdist",
            f"no *.tar.gz in {dist} — skipping (sdist consumers rebuild from source)",
        )
        return
    try:
        with tarfile.open(sdist, "r:gz") as tf:
            members = tf.getnames()
    except (OSError, tarfile.TarError) as exc:
        report("ERROR", "sdist", f"cannot read {sdist.name}: {exc}")
        return
    if contains_marker(members, pkg):
        report("OK", "sdist", f"{sdist.name} contains {pkg}/py.typed")
    else:
        report(
            "ERROR",
            "sdist",
            f"{sdist.name} is missing {pkg}/py.typed — sdist rebuilders "
            "(conda-forge, distros) would ship an untyped package",
        )


def main() -> int:
    global failures
    failures = 0

    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--package", help="import package name (auto-detected when unambiguous)")
    ap.add_argument("--root", type=Path, default=Path.cwd(), help="project root (default: cwd)")
    ap.add_argument("--dist", type=Path, help="artifacts directory (default: <root>/dist)")
    ap.add_argument(
        "--source-only", action="store_true", help="only check the source tree, skip wheel/sdist"
    )
    args = ap.parse_args()

    root = args.root.resolve()
    if not root.is_dir():
        print(f"ERROR usage: --root {root} is not a directory")
        return 2
    dist = (args.dist or root / "dist").resolve()

    found = locate_package(root, args.package)
    if found is None:
        print(f"FAIL: {failures} error(s)")
        return 1
    pkg_dir, pkg = found

    marker = pkg_dir / "py.typed"
    if marker.is_file():
        report("OK", "source", f"{marker.relative_to(root)} exists")
    else:
        report(
            "ERROR",
            "source",
            f"{pkg_dir.relative_to(root)}/py.typed missing — create it "
            f"(empty file) so PEP 561 checkers stop treating {pkg} as Any",
        )

    if not args.source_only:
        if dist.is_dir():
            check_wheel(dist, pkg)
            check_sdist(dist, pkg)
        else:
            report(
                "ERROR",
                "dist",
                f"{dist} does not exist — run `uv build` first, or pass --source-only",
            )

    if failures:
        print(f"FAIL: {failures} error(s)")
        return 1
    print("OK: py.typed verified")
    return 0


if __name__ == "__main__":
    sys.exit(main())
