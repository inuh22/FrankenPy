#!/usr/bin/env python3
# Adapted from paldom_python-skills/skills/python-testing/scripts/check_test_config.py
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Paldom (see ../../../../LICENSES/MIT.txt and ../../../../NOTICE)
# FrankenPy modifications: Reset finding buffers per main() invocation and standardized
# Python 3.11+ read-only header.
"""Read-only audit of pytest/coverage configuration in a Python package repo.

Finds the misconfigurations that make test infrastructure lie: shadowed or
split config sources, a config table the installed tools silently ignore,
missing branch coverage, and coverage gates that were never wired up.

This script only READS files. It never modifies the repo, never runs the test
suite, and never installs anything. Version checks that require executing tools
(e.g. `pytest --version`) are intentionally left to the caller.

Usage:
    python3 check_test_config.py [--root PATH] [--strict]

Output: one machine-readable line per finding:
    ERROR <file>: <message>
    WARN  <file>: <message>
    INFO  <file>: <message>

Exit codes: 0 = no errors (warnings allowed unless --strict), 1 = errors found.

Requires Python 3.11+ for full TOML-aware checks (stdlib tomllib).
"""

from __future__ import annotations

import argparse
import math
import re
import sys
import tomllib
from pathlib import Path

errors: list[str] = []
warnings: list[str] = []
infos: list[str] = []


def err(where: str, msg: str) -> None:
    errors.append(f"ERROR {where}: {msg}")


def warn(where: str, msg: str) -> None:
    warnings.append(f"WARN  {where}: {msg}")


def info(where: str, msg: str) -> None:
    infos.append(f"INFO  {where}: {msg}")


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        err(str(path), f"cannot read: {exc}")
        return ""


def has_section(text: str, section: str) -> bool:
    """Text-level TOML/INI section presence check, e.g. section='tool.pytest' or 'coverage'."""
    pattern = re.compile(r"^\s*\[" + re.escape(section) + r"([.:][A-Za-z0-9_.:-]+)?\]", re.M)
    return bool(pattern.search(text))


def has_exact_section(text: str, section: str) -> bool:
    pattern = re.compile(r"^\s*\[" + re.escape(section) + r"\]", re.M)
    return bool(pattern.search(text))


def addopts_as_string(value: object) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return " ".join(str(v) for v in value)
    return ""


def main() -> int:
    errors.clear()
    warnings.clear()
    infos.clear()

    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--root", type=Path, default=Path.cwd(), help="package repo root (default: cwd)"
    )
    ap.add_argument("--strict", action="store_true", help="treat warnings as errors")
    args = ap.parse_args()
    root = args.root.resolve()
    if not root.is_dir():
        err(str(root), "not a directory")
        print(errors[0], file=sys.stderr)
        print("FAIL: 1 error(s), 0 warning(s)")
        return 1

    pyproject = root / "pyproject.toml"
    pytest_ini = root / "pytest.ini"
    dot_pytest_ini = root / ".pytest.ini"
    toml_configs = [p for p in (root / "pytest.toml", root / ".pytest.toml") if p.is_file()]
    ini_configs = [p for p in (pytest_ini, dot_pytest_ini) if p.is_file()]
    setup_cfg = root / "setup.cfg"
    tox_ini = root / "tox.ini"
    coveragerc = root / ".coveragerc"

    pp_text = read_text(pyproject) if pyproject.is_file() else ""
    pp_data: dict = {}
    if pp_text:
        try:
            pp_data = tomllib.loads(pp_text)
        except tomllib.TOMLDecodeError as exc:
            err(str(pyproject), f"invalid TOML: {exc}")

    standalone_pytest_data: dict = {}
    for tcfg in toml_configs:
        t_text = read_text(tcfg)
        if t_text:
            try:
                parsed = tomllib.loads(t_text)
                if not standalone_pytest_data:
                    standalone_pytest_data = parsed
            except tomllib.TOMLDecodeError as exc:
                err(str(tcfg), f"invalid TOML: {exc}")

    tool = pp_data.get("tool", {}) if isinstance(pp_data.get("tool", {}), dict) else {}
    pp_pytest_tbl = tool.get("pytest")
    if pp_text and pp_data:
        pp_has_ini_options = isinstance(pp_pytest_tbl, dict) and "ini_options" in pp_pytest_tbl
        pp_has_native_pytest = isinstance(pp_pytest_tbl, dict) and any(
            k != "ini_options" for k in pp_pytest_tbl
        )
        pp_has_coverage = "coverage" in tool
    else:
        pp_has_ini_options = has_exact_section(pp_text, "tool.pytest.ini_options")
        pp_has_native_pytest = has_exact_section(pp_text, "tool.pytest")
        pp_has_coverage = has_section(pp_text, "tool.coverage")

    pp_has_pytest = pp_has_ini_options or pp_has_native_pytest

    # --- pytest config source conflicts (pytest reads the FIRST match only) ---
    # pytest 9 precedence: pytest.toml > .pytest.toml > pytest.ini > .pytest.ini > pyproject.toml > tox.ini > setup.cfg
    setup_cfg_text = read_text(setup_cfg) if setup_cfg.is_file() else ""
    tox_ini_text = read_text(tox_ini) if tox_ini.is_file() else ""
    setup_cfg_has_pytest = bool(setup_cfg_text) and has_exact_section(setup_cfg_text, "tool:pytest")
    tox_ini_has_pytest = bool(tox_ini_text) and has_exact_section(tox_ini_text, "pytest")
    setup_cfg_has_cov = bool(setup_cfg_text) and has_section(setup_cfg_text, "coverage")
    tox_ini_has_cov = bool(tox_ini_text) and has_section(tox_ini_text, "coverage")

    dedicated_configs = toml_configs + ini_configs
    all_pytest_sources: list[Path] = list(dedicated_configs)
    if pp_has_pytest:
        all_pytest_sources.append(pyproject)
    if tox_ini_has_pytest:
        all_pytest_sources.append(tox_ini)
    if setup_cfg_has_pytest:
        all_pytest_sources.append(setup_cfg)

    if len(dedicated_configs) >= 2:
        names = ", ".join(p.name for p in dedicated_configs)
        err(
            str(dedicated_configs[0]),
            f"multiple dedicated pytest config files present ({names}) — pytest reads only the highest-precedence match "
            "(pytest.toml > .pytest.toml > pytest.ini > .pytest.ini > pyproject.toml); keep exactly one source",
        )
    elif len(dedicated_configs) == 1 and len(all_pytest_sources) >= 2:
        cfg = dedicated_configs[0]
        others = ", ".join(p.name for p in all_pytest_sources[1:])
        err(
            str(cfg),
            f"{cfg.name} exists alongside other pytest config ({others}) — {cfg.name} takes precedence "
            "(pytest 9 order: pytest.toml > .pytest.toml > pytest.ini > .pytest.ini > pyproject.toml); keep exactly one source",
        )
    if setup_cfg_has_pytest and pp_has_pytest:
        warn(
            str(setup_cfg),
            "[tool:pytest] in setup.cfg alongside pytest config in pyproject.toml — only one source is read; merge and delete the loser",
        )
    if tox_ini_has_pytest and pp_has_pytest:
        warn(
            str(tox_ini),
            "[pytest] section in tox.ini alongside pytest config in pyproject.toml — only one source is read; merge and delete the loser",
        )

    # --- the two pyproject tables ---
    if pp_has_native_pytest and pp_has_ini_options:
        err(
            str(pyproject),
            "both [tool.pytest] and [tool.pytest.ini_options] present — pytest reads one table; merge into the one your pytest major supports",
        )
    elif pp_has_native_pytest:
        info(
            str(pyproject),
            "[tool.pytest] native table (pytest >= 9.0) — SILENTLY ignored on older pytest; confirm with `pytest --version`, or use [tool.pytest.ini_options] if < 9 must work",
        )

    if not all_pytest_sources:
        warn(
            str(root),
            "no pytest configuration found in pyproject.toml, pytest.toml, pytest.ini, setup.cfg, or tox.ini — add [tool.pytest.ini_options] (or [tool.pytest] on pytest >= 9) with testpaths and strict flags",
        )

    # --- coverage config source conflicts (.coveragerc wins) ---
    if coveragerc.is_file() and pp_has_coverage:
        err(
            str(coveragerc),
            ".coveragerc exists alongside [tool.coverage.*] in pyproject.toml — .coveragerc silently wins; keep exactly one source",
        )
    if setup_cfg_has_cov and pp_has_coverage:
        warn(
            str(setup_cfg),
            "[coverage:*] in setup.cfg alongside [tool.coverage.*] in pyproject.toml — split coverage configs drift; keep one source",
        )
    if tox_ini_has_cov and pp_has_coverage:
        warn(
            str(tox_ini),
            "[coverage:*] in tox.ini alongside [tool.coverage.*] in pyproject.toml — split coverage configs drift; keep one source",
        )

    # --- extract pytest addopts unconditionally (even when [tool.coverage] is absent) ---
    if isinstance(standalone_pytest_data.get("pytest"), dict):
        pytest_opts = standalone_pytest_data["pytest"]
    elif isinstance(pp_pytest_tbl, dict):
        pytest_opts = (
            pp_pytest_tbl.get("ini_options", {})
            if pp_has_ini_options
            else pp_pytest_tbl
        )
    else:
        pytest_opts = {}
    addopts = (
        addopts_as_string(pytest_opts.get("addopts", ""))
        if isinstance(pytest_opts, dict)
        else ""
    )
    addopts_source = str(toml_configs[0]) if toml_configs and standalone_pytest_data else str(pyproject)
    has_cov_addopts = "--cov" in addopts.split() or "--cov=" in addopts
    if has_cov_addopts:
        info(
            addopts_source,
            "--cov baked into pytest addopts — every run (incl. single-test debugging) pays coverage overhead; --no-cov disables per run",
        )

    # Check --cov-fail-under value in addopts if present.
    cov_fail_under_match = re.search(r"--cov-fail-under(?:=|\s+)(\S+)", addopts)
    addopts_valid_gate = False
    if cov_fail_under_match:
        raw_gate = cov_fail_under_match.group(1)
        try:
            gate_val = float(raw_gate)
        except ValueError:
            warn(addopts_source, f"--cov-fail-under={raw_gate!r} is not a valid number")
        else:
            if not math.isfinite(gate_val) or gate_val <= 0:
                warn(
                    addopts_source,
                    f"--cov-fail-under={raw_gate} disables coverage enforcement — set a positive threshold (e.g., 80-90)",
                )
            else:
                addopts_valid_gate = True

    any_coverage_config = pp_has_coverage or coveragerc.is_file() or setup_cfg_has_cov or tox_ini_has_cov
    if not any_coverage_config:
        info(
            str(root),
            "no coverage configuration found ([tool.coverage.*], .coveragerc, setup.cfg, or tox.ini) — add [tool.coverage.run] with branch = true and [tool.coverage.report] fail_under",
        )
        if has_cov_addopts and not addopts_valid_gate and not cov_fail_under_match:
            warn(
                addopts_source,
                "--cov configured in pytest addopts without a positive coverage gate — add [tool.coverage.report] fail_under or --cov-fail-under",
            )

    # --- key-level coverage checks ---
    if pp_has_coverage and isinstance(tool.get("coverage"), dict):
        cov = tool["coverage"]
        run = cov.get("run", {}) if isinstance(cov.get("run", {}), dict) else {}
        report = cov.get("report", {}) if isinstance(cov.get("report", {}), dict) else {}

        if run.get("branch") is not True:
            warn(
                str(pyproject),
                "[tool.coverage.run] branch is not true — line-only coverage overstates; set branch = true",
            )
        if run.get("parallel") is True and run.get("relative_files") is not True:
            warn(
                str(pyproject),
                "[tool.coverage.run] parallel = true without relative_files = true — combining data across paths/runners will mismatch files",
            )

        report_valid_gate = False
        if "fail_under" in report:
            fu = report["fail_under"]
            if isinstance(fu, bool) or not isinstance(fu, (int, float)) or not math.isfinite(fu):
                warn(
                    str(pyproject),
                    f"[tool.coverage.report] fail_under = {fu!r} is not numeric — set a positive threshold (e.g., 80-90)",
                )
            elif fu <= 0:
                warn(
                    str(pyproject),
                    f"[tool.coverage.report] fail_under = {fu} disables coverage enforcement — set a positive threshold (e.g., 80-90)",
                )
            else:
                report_valid_gate = True
        if not report_valid_gate and not addopts_valid_gate and "fail_under" not in report and not cov_fail_under_match:
            warn(
                str(pyproject),
                "no coverage gate found — set fail_under under [tool.coverage.report] (80-90), then prove it trips with a non-zero exit",
            )

    for line in errors + warnings + infos:
        print(line, file=sys.stderr)
    n_fail = len(errors) + (len(warnings) if args.strict else 0)
    print(
        f"{'FAIL' if n_fail else 'OK'}: {len(errors)} error(s), {len(warnings)} warning(s), {len(infos)} info"
    )
    return 1 if n_fail else 0


if __name__ == "__main__":
    sys.exit(main())
