#!/usr/bin/env python3
# Adapted from paldom_python-skills/skills/python-lint/scripts/check_ruff_config.py
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Paldom (see ../../../../LICENSES/MIT.txt and ../../../../NOTICE)
# FrankenPy modifications: Reset findings per main() call and standardized FrankenPy MIT header.
"""Read-only sanity checker for a repo's Ruff lint/format configuration.

Detects the footguns that most often bite Ruff setups and migrations:
leftover Black/Flake8/isort configs, reliance on Ruff's (version-dependent) default rule set,
E501 double-reporting, formatter-conflicting rules, select = ["ALL"],
missing target-version, deprecated top-level lint keys, and
per-file-ignores patterns that match no files.

Usage:
    python3 check_ruff_config.py [--root PATH] [--strict]

Never modifies any file. Output is machine-readable, one finding per line:
    ERROR <file>: <message>
    WARN  <file>: <message>

Exit codes: 0 = clean (warnings allowed unless --strict), 1 = findings,
2 = environment/usage problem (e.g. Python < 3.11, missing pyproject.toml).
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python < 3.11
    print("ERROR environment: Python 3.11+ required (tomllib)", file=sys.stderr)
    sys.exit(2)

# Lint rules that fight `ruff format` (docs.astral.sh/ruff/formatter/#conflicting-lint-rules).
# W191/E111/E114/E117 also conflict but are preview-only rules — a plain
# select = ["E", "W"] does not enable them, so warning on them would be noise.
FORMATTER_CONFLICTS = (  # https://docs.astral.sh/ruff/formatter/#conflicting-lint-rules (2026-09)
    "COM812",
    "COM819",
    "Q000",
    "Q001",
    "Q002",
    "Q003",
    "Q004",
    "D203",
    "D206",
    "D300",
)  # ISC001 is fine with the formatter; ISC002 conflicts only without ISC001 + allow-multiline=false
PREVIEW_FORMATTER_CONFLICTS = ("W191", "E111", "E114", "E117")
LEGACY_TOOLS = ("black", "flake8", "isort", "pyupgrade", "autoflake")
# Lint settings that belong under [tool.ruff.lint], not top-level [tool.ruff]
DEPRECATED_TOP_LEVEL = (
    "select",
    "extend-select",
    "ignore",
    "extend-ignore",
    "per-file-ignores",
    "fixable",
    "unfixable",
    "external",
)

findings: list[tuple[str, str, str]] = []  # (level, file, message)


def err(where: str, msg: str) -> None:
    findings.append(("ERROR", where, msg))


def warn(where: str, msg: str) -> None:
    findings.append(("WARN ", where, msg))


def _split_code(code: str) -> tuple[str, str]:
    """Split 'ISC001' -> ('ISC', '001'); 'E5' -> ('E', '5')."""
    m = re.match(r"^([A-Z]+)([0-9]*)$", code)
    return (m.group(1), m.group(2)) if m else (code, "")


def selected(code: str, select: list[str]) -> bool:
    """True if `select` turns on rule `code`, using Ruff's selector semantics.

    A selector matches when its alphabetic linter prefix equals the code's
    (so "I" matches I001 but NOT ISC001, "C" matches C4xx/C9xx but NOT COM812)
    and its digit part is a prefix of the code's digits.
    """
    if "ALL" in select:
        return True
    code_alpha, code_digits = _split_code(code)
    for sel in select:
        sel_alpha, sel_digits = _split_code(sel.strip())
        if sel_alpha == code_alpha and code_digits.startswith(sel_digits):
            return True
    return False


def check_legacy_remnants(root: Path, pyproject: dict) -> None:
    for name in (".flake8", ".isort.cfg"):
        if (root / name).is_file():
            err(
                name,
                "legacy config file present — Ruff never reads it; translate to [tool.ruff*] and delete",
            )
    for name in ("setup.cfg", "tox.ini"):
        p = root / name
        if p.is_file():
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for section in ("[flake8]", "[isort]"):
                if re.search(rf"^\s*{re.escape(section)}\s*$", text, re.MULTILINE):
                    err(
                        name,
                        f"legacy {section} section present — Ruff never reads it; translate and delete",
                    )
    tool = pyproject.get("tool", {})
    for legacy in ("black", "isort"):
        if legacy in tool:
            err(
                "pyproject.toml",
                f"[tool.{legacy}] present alongside Ruff — silently ignored by Ruff and a conflict source; translate and delete",
            )

    # legacy tools still declared as dependencies
    dep_lists: list[tuple[str, list]] = []
    project = pyproject.get("project", {})
    dep_lists.append(("project.dependencies", project.get("dependencies", []) or []))
    for group, deps in (project.get("optional-dependencies", {}) or {}).items():
        dep_lists.append((f"project.optional-dependencies.{group}", deps or []))
    for group, deps in (pyproject.get("dependency-groups", {}) or {}).items():
        deps = [d for d in (deps or []) if isinstance(d, str)]  # skip include-group tables
        dep_lists.append((f"dependency-groups.{group}", deps))
    for where, deps in dep_lists:
        for dep in deps:
            base = re.split(r"[\s\[<>=!~;]", dep.strip(), maxsplit=1)[0].lower()
            if base in LEGACY_TOOLS or base.startswith("flake8-"):
                warn(
                    "pyproject.toml",
                    f"{where} still lists {base!r} — Ruff replaces it; remove unless using the documented hybrid pattern",
                )


_MAX_BRACE_PATTERNS = 64
_MAX_BRACE_DEPTH = 4
_WILDCARD_ALL_PY = frozenset({"*", "*.py", "**/*.py", "./*.py", "./**/*.py"})


def _expand_braces(pattern: str, *, _depth: int = 0) -> list[str]:
    """Expand brace globs like '{tests,scripts}/*.py' with strict depth & count caps."""
    if _depth >= _MAX_BRACE_DEPTH:
        return [pattern]
    m = re.search(r"\{([^{}]+)\}", pattern)
    if not m:
        return [pattern]
    prefix = pattern[: m.start()]
    suffix = pattern[m.end() :]
    expanded: list[str] = []
    for option in m.group(1).split(","):
        for item in _expand_braces(f"{prefix}{option.strip()}{suffix}", _depth=_depth + 1):
            expanded.append(item)
            if len(expanded) >= _MAX_BRACE_PATTERNS:
                return expanded
    return expanded


def _is_safe_repo_glob(pattern: str) -> bool:
    if not pattern or pattern.startswith(("/", "\\")) or ":" in pattern.split("/", 1)[0]:
        return False
    parts = re.split(r"[/\\]", pattern)
    return ".." not in parts


def check_ruff_tables(root: Path, ruff: dict, where: str = "pyproject.toml") -> None:
    if not isinstance(ruff, dict):
        warn(where, "ruff configuration is not a TOML table")
        return
    for key in DEPRECATED_TOP_LEVEL:
        if key in ruff:
            warn(
                where,
                f"[tool.ruff] {key!r} at top level is deprecated — move it under [tool.ruff.lint]",
            )

    raw_lint = ruff.get("lint", {})
    lint = raw_lint if isinstance(raw_lint, dict) else {}
    raw_select = lint.get("select") if isinstance(lint.get("select"), list) else (
        ruff.get("select") if isinstance(ruff.get("select"), list) else []
    )
    raw_extend_select = lint.get("extend-select") if isinstance(lint.get("extend-select"), list) else []
    select = [s for s in raw_select if isinstance(s, str)]
    extend_select = [s for s in raw_extend_select if isinstance(s, str)]
    ignore_sources = (
        lint.get("ignore"),
        lint.get("extend-ignore"),
        ruff.get("ignore"),
        ruff.get("extend-ignore"),
    )
    ignore = {
        s
        for src in ignore_sources
        if isinstance(src, list)
        for s in src
        if isinstance(s, str)
    }
    effective_select = select + extend_select

    if not effective_select:
        warn(
            where,
            "no [tool.ruff.lint] select — you are on Ruff's default rule set, which changed from E+F to 413 rules in 0.16 and moves on upgrades; write an explicit select",
        )
    if "ALL" in effective_select:
        warn(
            where,
            'select includes "ALL" — every Ruff upgrade silently enables new rules; prefer an explicit list (or hard-pin Ruff and review each bump)',
        )

    if effective_select and (not selected("S", effective_select) or "S" in ignore):
        warn(
            where,
            '[tool.ruff.lint] disables or omits "S" (flake8-bandit security rules) — keep "S" enabled to catch security footguns automatically',
        )

    # This skill's default posture is lint + `ruff format` together, so
    # formatter-conflicting rules are always worth flagging.
    if effective_select:
        if selected("E501", effective_select) and "E501" not in ignore:
            warn(
                where,
                'E501 enabled while using ruff format — the formatter owns line length; add "E501" to [tool.ruff.lint] ignore',
            )
        preview_enabled = bool(ruff.get("preview") or lint.get("preview"))
        for code in FORMATTER_CONFLICTS:
            if code not in ignore and selected(code, effective_select):
                warn(
                    where,
                    f"{code} conflicts with ruff format — remove its prefix from select or add it to ignore (docs.astral.sh/ruff/formatter/#conflicting-lint-rules)",
                )
        for code in PREVIEW_FORMATTER_CONFLICTS:
            if code not in ignore and (
                (preview_enabled and selected(code, effective_select))
                or code in effective_select
            ):
                warn(
                    where,
                    f"{code} (preview rule) conflicts with ruff format — remove it or add it to ignore (docs.astral.sh/ruff/formatter/#conflicting-lint-rules)",
                )

    for key_name in ("per-file-ignores", "extend-per-file-ignores"):
        pfi = lint.get(key_name) or ruff.get(key_name) or {}
        if not isinstance(pfi, dict):
            continue
        for pattern, codes in pfi.items():
            if not isinstance(pattern, str):
                continue
            code_list = [c for c in codes if isinstance(c, str)] if isinstance(codes, list) else []
            if pattern.strip() in _WILDCARD_ALL_PY and "S" in code_list:
                warn(
                    where,
                    f'{key_name} pattern {pattern!r} disables "S" (flake8-bandit) across all Python files',
                )
            expanded = [p for p in _expand_braces(pattern) if _is_safe_repo_glob(p)]
            if not expanded:
                warn(
                    where,
                    f"{key_name} pattern {pattern!r} escapes repo root or is invalid — use repo-relative globs",
                )
                continue
            try:
                # Ruff anchors patterns containing "/" to the project root; only bare
                # basename patterns (no "/") match anywhere in the directory tree.
                matched = any(
                    next(root.glob(p), None) is not None
                    or ("/" not in p and next(root.glob(f"**/{p}"), None) is not None)
                    for p in expanded
                )
            except (ValueError, NotImplementedError, OSError):
                continue
            if not matched:
                warn(
                    where,
                    f"{key_name} pattern {pattern!r} matches no files — typo? the ignore silently never applies",
                )


def check_target_version(pyproject: dict, ruff: dict | None = None, where: str = "pyproject.toml") -> None:
    tool_tbl = pyproject.get("tool") if isinstance(pyproject.get("tool"), dict) else {}
    proj_tbl = pyproject.get("project") if isinstance(pyproject.get("project"), dict) else {}
    ruff_tbl = ruff if isinstance(ruff, dict) else (tool_tbl.get("ruff") if isinstance(tool_tbl.get("ruff"), dict) else {})
    requires = proj_tbl.get("requires-python")
    if not ruff_tbl.get("target-version") and not requires:
        warn(
            where,
            "neither target-version nor project.requires-python is set — Ruff falls back to its default target-version (py311 in Ruff 0.16+) and UP autofixes may emit syntax your oldest runtime cannot parse",
        )


def main() -> int:
    findings.clear()
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--root", type=Path, default=Path.cwd(), help="repo root to check (default: cwd)"
    )
    ap.add_argument("--strict", action="store_true", help="exit 1 on warnings too")
    args = ap.parse_args()
    root = args.root.resolve()

    if not root.is_dir():
        print(f"ERROR usage: --root {root} is not a directory", file=sys.stderr)
        return 2
    pyproject_path = root / "pyproject.toml"
    ruff_toml = [n for n in ("ruff.toml", ".ruff.toml") if (root / n).is_file()]
    pyproject: dict = {}
    if pyproject_path.is_file():
        try:
            pyproject = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            print(f"ERROR pyproject.toml: cannot parse: {exc}", file=sys.stderr)
            return 2
    elif not ruff_toml:
        print(
            f"ERROR {pyproject_path}: not found (and no ruff.toml/.ruff.toml) — run from (or --root to) the package repo",
            file=sys.stderr,
        )
        return 2

    tool_tbl = pyproject.get("tool")
    ruff_cfg = tool_tbl.get("ruff") if isinstance(tool_tbl, dict) else None

    if ruff_cfg is None and not ruff_toml:
        err(
            "pyproject.toml",
            "no [tool.ruff] section (and no ruff.toml) — Ruff is not configured; see python-lint-and-precommit SKILL.md",
        )
    if ruff_cfg is not None and ruff_toml:
        warn(
            "pyproject.toml",
            f"both [tool.ruff] and {ruff_toml[0]} exist — Ruff uses {ruff_toml[0]} and ignores [tool.ruff]; keep exactly one config source",
        )
    if ruff_toml:
        rt_name = ruff_toml[0]
        try:
            rt_cfg = tomllib.loads((root / rt_name).read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            err(rt_name, f"cannot parse: {exc}")
        else:
            check_ruff_tables(root, rt_cfg, where=rt_name)
            check_target_version(pyproject, ruff=rt_cfg, where=rt_name)

    if ruff_cfg is not None and not ruff_toml:
        check_ruff_tables(root, ruff_cfg, where="pyproject.toml")
        check_target_version(pyproject, ruff=ruff_cfg, where="pyproject.toml")
    if ruff_cfg is not None or ruff_toml:
        check_legacy_remnants(root, pyproject)

    n_err = n_warn = 0
    for level, where, msg in findings:
        print(f"{level} {where}: {msg}", file=sys.stderr)
        if level == "ERROR":
            n_err += 1
        else:
            n_warn += 1
    failed = n_err > 0 or (args.strict and n_warn > 0)
    print(f"{'FAIL' if failed else 'OK'}: {n_err} error(s), {n_warn} warning(s)")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
