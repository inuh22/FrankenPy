#!/usr/bin/env python3
# Adapted from paldom_python-skills/skills/python-ci/scripts/check_workflows.py
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Paldom (see ../../../../LICENSES/MIT.txt and ../../../../NOTICE)
# FrankenPy modifications: Reset findings per main() call, updated W001 guidance to permissions: {},
# hardened per-job permissions/block-scalar/multiline flow-list/job-level always()/uppercase SHA checks,
# and added MIT header.
"""Read-only hygiene checks for GitHub Actions workflow files.

Scans .github/workflows/*.yml|*.yaml and prints one finding per line:

    ERROR <file>:<line>: [E00x] <message>
    WARN  <file>:<line>: [W00x] <message>

Never modifies anything. Exit codes: 0 = no errors (warnings allowed),
1 = errors found (or warnings with --strict), 2 = usage problem (no
workflow files found).

Checks
  E001  `uses:` ref is not a 40-hex commit SHA (mutable tag/branch — repointable)
  E002  unquoted python-version ending in 0 (YAML parses 3.10 as the float 3.1)
  E003  aggregator-style job (all-checks-passed/…) without `if: always()` —
        it gets skipped when a dependency fails, and skipped counts as success
  E004  `permissions: write-all` grants blanket write access to GITHUB_TOKEN
  W001  file sets no `permissions:` at workflow or job level (inherits repo default)
  W002  `pull_request_target` trigger present (secrets + untrusted fork input)
  W003  no `merge_group` trigger (only with --require-merge-group)
  W004  unquoted numeric python-version (works today, fragile — quote it)

Usage:
    python3 scripts/check_workflows.py [--repo PATH] [--require-merge-group] [--strict]
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
DOCKER_DIGEST_RE = re.compile(r"@sha256:([0-9a-fA-F]{64})$")
USES_RE = re.compile(
    r"(?:^\s*(?:-\s+)?|\{\s*|,\s*)['\"]?uses['\"]?\s*:\s*(['\"]?)([^'\"#\s,}]+)\1"
)
JOB_KEY_RE = re.compile(r"^(\s+)['\"]?([A-Za-z_][A-Za-z0-9_-]*)['\"]?:\s*(?:#.*)?$")
# Capture full indent up to the mapping key (including any "- " list-item prefix)
# so sibling keys in the same list-item mapping are never swallowed as block-scalar text.
BLOCK_SCALAR_RE = re.compile(r"^(\s*(?:-\s+)?)[^#:\n]+:\s*[|>][+-]?\d*[+-]?\s*(?:#.*)?$")
AGGREGATOR_NAME_RE = re.compile(
    r"(all[-_]?checks|checks[-_]?passed|all[-_]?green|aggregate|ci[-_]?gate|status[-_]?check)",
    re.IGNORECASE,
)
ALWAYS_RE = re.compile(r"^\s*if:\s*.*always\(\)")
PV_INLINE_RE = re.compile(r"^\s*(?:-\s+)?python-version:\s*(\S.*?)\s*(?:#.*)?$")
BARE_VERSION_RE = re.compile(r"^\d+\.\d+$")
LIST_ITEM_RE = re.compile(r"^(\s*)-\s*(.+?)\s*(?:#.*)?$")


def strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def iter_yaml_code_lines(lines: list[str]) -> list[tuple[int, str]]:
    """Yield (1-based lineno, line) skipping comments and YAML block-scalar bodies."""
    out: list[tuple[int, str]] = []
    scalar_indent: int | None = None
    for lineno, ln in enumerate(lines, 1):
        if scalar_indent is not None:
            if not ln.strip():
                continue
            if indent_of(ln) > scalar_indent:
                continue
            scalar_indent = None
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        out.append((lineno, ln))
        m = BLOCK_SCALAR_RE.match(ln)
        if m:
            scalar_indent = len(m.group(1))
    return out

findings: list[tuple[str, Path, int, str, str]] = []


def add(level: str, path: Path, line: int, code: str, msg: str) -> None:
    findings.append((level, path, line, code, msg))


def indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def check_uses(path: Path, lineno: int, line: str) -> None:
    code_only = strip_comment(line)
    for m in USES_RE.finditer(code_only):
        ref = m.group(2)
        if ref.startswith("./"):
            continue  # same-repo action/workflow: no ref to pin
        if ref.startswith("docker://"):
            dm = DOCKER_DIGEST_RE.search(ref)
            if not dm or set(dm.group(1)) == {"0"}:
                add(
                    "ERROR",
                    path,
                    lineno,
                    "E001",
                    f"docker action {ref!r} is not pinned by a valid 64-hex digest (@sha256:...)",
                )
            continue
        if "@" not in ref:
            add(
                "ERROR",
                path,
                lineno,
                "E001",
                f"action {ref!r} has no ref at all — pin to a full commit SHA",
            )
            continue
        pin = ref.rsplit("@", 1)[1]
        if not SHA_RE.match(pin):
            add(
                "ERROR",
                path,
                lineno,
                "E001",
                f"action {ref!r} pinned to mutable ref {pin!r} — use the full 40-char "
                "commit SHA with a trailing `# vX.Y.Z` comment",
            )


def check_python_versions(path: Path, code_lines: list[tuple[int, str]]) -> None:
    def flag(token: str, lineno: int) -> None:
        token = token.strip()
        if token.startswith(("'", '"')):
            return
        if BARE_VERSION_RE.match(token):
            if token.split(".")[1].endswith("0"):
                add(
                    "ERROR",
                    path,
                    lineno,
                    "E002",
                    f"unquoted python-version {token} is YAML for the float "
                    f"{float(token)} — quote it: '{token}'",
                )
            else:
                add(
                    "WARN",
                    path,
                    lineno,
                    "W004",
                    f"unquoted numeric python-version {token} — quote it; "
                    "trailing-zero versions (3.10) silently break",
                )

    i = 0
    while i < len(code_lines):
        lineno, line = code_lines[i]
        m = PV_INLINE_RE.match(line)
        i += 1
        if not m:
            continue
        value = strip_comment(m.group(1)).strip()
        if value.startswith("["):
            chunk_lines = [(lineno, value)]
            while "]" not in chunk_lines[-1][1] and i < len(code_lines):
                next_lineno, next_line = code_lines[i]
                chunk_lines.append((next_lineno, strip_comment(next_line).strip()))
                i += 1
            for chunk_lineno, chunk in chunk_lines:
                cleaned = chunk.lstrip("[").split("]", 1)[0]
                for token in cleaned.split(","):
                    if token.strip():
                        flag(token, chunk_lineno)
        elif value:  # scalar form: python-version: 3.10
            flag(value, lineno)
    # block-list form: python-version:\n  - 3.10 (or same-indent - 3.10)
    for idx, (_, line) in enumerate(code_lines):
        if re.match(r"^\s*python-version:\s*(?:#.*)?$", line):
            base_indent = indent_of(line)
            j = idx + 1
            while j < len(code_lines):
                item_lineno, raw_j = code_lines[j]
                item = LIST_ITEM_RE.match(raw_j)
                if not item or indent_of(raw_j) < base_indent:
                    break
                flag(item.group(2), item_lineno)
                j += 1


def job_blocks(code_lines: list[tuple[int, str]]) -> list[tuple[str, int, list[tuple[int, str]]]]:
    """Return (job_name, start_lineno, block_code_lines) for each job under `jobs:`."""
    blocks: list[tuple[str, int, list[tuple[int, str]]]] = []
    try:
        jobs_pos = next(
            idx for idx, (_, ln) in enumerate(code_lines) if re.match(r"^['\"]?jobs['\"]?:\s*(#.*)?$", ln)
        )
    except StopIteration:
        return blocks
    job_indent = None
    current: tuple[str, int, list[tuple[int, str]]] | None = None
    for lineno, ln in code_lines[jobs_pos + 1 :]:
        ind = indent_of(ln)
        if ind == 0:  # left the jobs: mapping
            break
        m = JOB_KEY_RE.match(ln)
        if m and (job_indent is None or ind == job_indent):
            job_indent = ind
            if current:
                blocks.append(current)
            current = (m.group(2), lineno, [])
        elif current:
            current[2].append((lineno, ln))
    if current:
        blocks.append(current)
    return blocks


def check_file(path: Path, require_merge_group: bool) -> None:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        add("ERROR", path, 1, "E000", f"cannot read file: {exc}")
        return
    lines = text.splitlines()
    code_lines = iter_yaml_code_lines(lines)

    for n, ln in code_lines:
        code_only = strip_comment(ln)
        check_uses(path, n, ln)
        if re.search(
            r"^\s*(?:['\"]?on['\"]?\s*:\s*(?:\[[^\]]*\b)?)?(?:-\s+)?['\"]?pull_request_target['\"]?(?:\s*:|\s*[,\]\s]|$)",
            code_only,
        ):
            add(
                "WARN",
                path,
                n,
                "W002",
                "pull_request_target trigger — runs with base-repo secrets on "
                "untrusted fork input; audit or replace with pull_request",
            )
        if re.match(r"^\s*['\"]?permissions['\"]?\s*:\s*['\"]?write-all['\"]?\s*$", code_only):
            add(
                "ERROR",
                path,
                n,
                "E004",
                "permissions: write-all grants blanket write scope — set `permissions: {}` "
                "at workflow level and grant minimal per-job permissions",
            )

    check_python_versions(path, code_lines)

    jobs = job_blocks(code_lines)
    has_top_permissions = any(
        indent_of(ln) == 0 and re.match(r"^['\"]?permissions['\"]?\s*:", strip_comment(ln))
        for _, ln in code_lines
    )
    if not has_top_permissions:
        if not jobs:
            add(
                "WARN",
                path,
                1,
                "W001",
                "no `permissions:` block — GITHUB_TOKEN inherits the repo default "
                "(often broad write); set `permissions: {}` at workflow level and grant minimal per-job permissions",
            )
        else:
            for name, lineno, block in jobs:
                prop_indent = min((indent_of(ln) for _, ln in block), default=-1)
                has_job_perms = any(
                    indent_of(ln) == prop_indent and re.match(r"^\s*permissions\s*:", strip_comment(ln))
                    for _, ln in block
                )
                if not has_job_perms:
                    add(
                        "WARN",
                        path,
                        lineno,
                        "W001",
                        f"job {name!r} sets no `permissions:` and workflow has no top-level `permissions:` — "
                        "GITHUB_TOKEN inherits the repo default (often broad write); set top-level `permissions: {}`",
                    )

    has_pull_request = any(
        re.search(
            r"^\s*(?:on\s*:\s*(?:\[[^\]]*\b)?)?(?:-\s+)?['\"]?pull_request['\"]?(?:\s*:|\s*[,\]\s]|$)",
            strip_comment(ln),
        )
        for _, ln in code_lines
    )
    if (
        require_merge_group
        and has_pull_request
        and not any(
            re.search(
                r"^\s*(?:on\s*:\s*(?:\[[^\]]*\b)?)?(?:-\s+)?['\"]?merge_group['\"]?(?:\s*:|\s*[,\]\s]|$)",
                strip_comment(ln),
            )
            for _, ln in code_lines
        )
    ):
        add(
            "WARN",
            path,
            1,
            "W003",
            "no merge_group trigger — with a merge queue enabled, required checks "
            "from this workflow never report at queue time",
        )

    for name, lineno, block in jobs:
        if AGGREGATOR_NAME_RE.search(name):
            prop_indent = min((indent_of(ln) for _, ln in block), default=-1)
            job_props = [strip_comment(ln) for _, ln in block if indent_of(ln) == prop_indent]
            has_needs = any(re.match(r"^\s*needs\s*:", ln) for ln in job_props)
            has_always = any(ALWAYS_RE.match(ln) for ln in job_props)
            if has_needs and not has_always:
                add(
                    "ERROR",
                    path,
                    lineno,
                    "E003",
                    f"aggregator job {name!r} has needs: but no job-level `if: always()` — "
                    "it will be SKIPPED when a dependency fails, and a skipped "
                    "required check counts as success",
                )


def main() -> int:
    findings.clear()
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument(
        "--repo",
        type=Path,
        default=Path.cwd(),
        help="repo root containing .github/workflows/ (default: cwd)",
    )
    ap.add_argument(
        "--require-merge-group",
        action="store_true",
        help="warn when a workflow lacks a merge_group trigger",
    )
    ap.add_argument("--strict", action="store_true", help="treat warnings as errors")
    args = ap.parse_args()

    wf_dir = args.repo / ".github" / "workflows"
    files = sorted(p for p in wf_dir.glob("*.y*ml") if p.is_file()) if wf_dir.is_dir() else []
    if not files:
        print(f"ERROR {wf_dir}: no workflow files found", file=sys.stderr)
        return 2

    for f in files:
        check_file(f, args.require_merge_group)

    for level, path, line, code, msg in findings:
        stream = sys.stderr if level == "ERROR" else sys.stdout
        print(f"{level:<5} {path}:{line}: [{code}] {msg}", file=stream)

    n_err = sum(1 for f in findings if f[0] == "ERROR")
    n_warn = len(findings) - n_err
    failed = n_err + (n_warn if args.strict else 0)
    print(
        f"{'FAIL' if failed else 'OK'}: {n_err} error(s), {n_warn} warning(s) "
        f"across {len(files)} workflow file(s)"
    )
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
