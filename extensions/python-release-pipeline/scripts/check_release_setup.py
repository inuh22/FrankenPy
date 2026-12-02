#!/usr/bin/env python3
# Adapted from paldom_python-skills/skills/python-release/scripts/check_release_setup.py
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Paldom (see ../../../LICENSES/MIT.txt and ../../../NOTICE)
# FrankenPy modifications: Reset findings per main() call, standardized FrankenPy MIT header,
# comment/block-scalar-aware YAML parsing, uppercase SHA & docker:// digest enforcement,
# scoped on: trigger checks, OIDC id-token: write job-isolation audit, and removeprefix("v").
"""Read-only audit of a Python package repo's release setup.

Applicability: Publishable Python libraries only — skip for deployed web apps
(use `python-web-deployment` for container/PaaS web deployments).

Checks the failure modes that break automated releases:
  - uv.lock desync (lockfile version != pyproject version)  [the #1 breaker]
  - git tag / pyproject version disagreement
  - publish workflow hygiene: tag trigger, id-token: write, gated environment,
    SHA-pinned actions, no pull_request_target, no leftover long-lived tokens

This script NEVER modifies the repository — it only reads files and runs
read-only `git tag` commands.

Usage:
    python3 check_release_setup.py [--repo PATH] [--strict]

Output: one `LEVEL <check-id> <path>: message` line per finding
(LEVEL in {ERROR, WARN, OK, INFO}), then a summary line.
Exit codes: 0 = no errors (warnings allowed unless --strict),
1 = errors found, 2 = cannot run (bad invocation / unsupported Python).
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python < 3.11
    print("ERROR python-version -: needs Python 3.11+ (tomllib)", file=sys.stderr)
    sys.exit(2)

SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
DOCKER_DIGEST_RE = re.compile(r"@sha256:[0-9a-fA-F]{64}$")
VERSION_PREFIX_RE = re.compile(
    r"^v?(\d+(?:\.\d+)*)(?:[-._]?(a|alpha|b|beta|rc)(\d*))?(?:[-._]?post(\d*))?(?:[-._]?dev(\d*))?$",
    re.IGNORECASE,
)
USES_LINE_RE = re.compile(
    r"(?:^(?:-\s+)?|\{\s*|,\s*)['\"]?uses['\"]?\s*:\s*(['\"]?)([^'\"#\s,}]+)\1"
)
BLOCK_SCALAR_RE = re.compile(r"^((?:-\s+)?)[^#:\n\"']+:\s*[|>][+-]?\d*[+-]?\s*$")
TOKEN_HINTS = ("PYPI_API_TOKEN", "UV_PUBLISH_TOKEN", "TWINE_PASSWORD", "TWINE_USERNAME")
PUBLISH_HINTS = ("pypi", "uv publish", "twine upload")
_PRE_RANK = {"a": 1, "alpha": 1, "b": 2, "beta": 2, "rc": 3}

findings: list[tuple[str, str, str, str]] = []  # (level, check, path, msg)


def add(level: str, check: str, path: str, msg: str) -> None:
    findings.append((level, check, path, msg))


def normalize(name: str) -> str:
    """PEP 503 name normalization."""
    return re.sub(r"[-_.]+", "-", name).lower()


def release_tuple(version: str) -> tuple[int, ...] | None:
    """Numeric release segment of a version/tag ('v1.2.3rc1' -> (1, 2, 3))."""
    m = re.match(r"^v?(\d+(?:\.\d+)*)", version.strip())
    if not m:
        return None
    return tuple(int(p) for p in m.group(1).split("."))


def version_sort_key(version: str) -> tuple[tuple[int, ...], int, int, int, str] | None:
    """PEP 440-aligned ordering key so final releases sort above prereleases (1.2.3 > 1.2.3rc1)."""
    rel = release_tuple(version)
    if rel is None:
        return None
    m = VERSION_PREFIX_RE.match(version.strip())
    if not m:
        return (rel, 1, 0, 0, version)
    pre_kind, pre_num, post_num, dev_num = m.group(2), m.group(3), m.group(4), m.group(5)
    if dev_num is not None:
        return (rel, -1, 0, int(dev_num or 0), version)
    if pre_kind is not None:
        return (rel, 0, _PRE_RANK.get(pre_kind.lower(), 0), int(pre_num or 0), version)
    if post_num is not None:
        return (rel, 2, 0, int(post_num or 0), version)
    return (rel, 1, 0, 0, version)


def load_toml(path: Path) -> dict | None:
    try:
        with path.open("rb") as fh:
            return tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        add("ERROR", "toml-parse", str(path), f"cannot parse: {exc}")
        return None


def check_pyproject(repo: Path) -> tuple[str | None, str | None, bool]:
    """Return (normalized_name, static_version, is_dynamic)."""
    pyproject = repo / "pyproject.toml"
    if not pyproject.is_file():
        add("ERROR", "pyproject-missing", str(pyproject), "no pyproject.toml — nothing to release")
        return None, None, False
    data = load_toml(pyproject)
    if data is None:
        return None, None, False
    project = data.get("project", {})
    name = project.get("name")
    if not name:
        add("ERROR", "project-name", str(pyproject), "[project] has no name")
        return None, None, False
    dynamic = "version" in project.get("dynamic", [])
    version = project.get("version")
    if dynamic:
        add(
            "OK",
            "version-mode",
            str(pyproject),
            "dynamic versioning (git-tag-derived); skipping static version checks",
        )
        return normalize(name), None, True
    if not version:
        add(
            "ERROR",
            "version-missing",
            str(pyproject),
            '[project] has neither version nor dynamic = ["version"]',
        )
        return normalize(name), None, False
    add("OK", "version-mode", str(pyproject), f"static version {version}")
    return normalize(name), str(version), False


def check_lock_desync(repo: Path, name: str, version: str) -> None:
    lock = repo / "uv.lock"
    if not lock.is_file():
        add("INFO", "uv-lock", str(lock), "no uv.lock (not uv-managed, or lockfile not committed)")
        return
    data = load_toml(lock)
    if data is None:
        return
    for pkg in data.get("package", []):
        if normalize(str(pkg.get("name", ""))) == name:
            locked = str(pkg.get("version", ""))
            if locked == version:
                add("OK", "lock-sync", str(lock), f"uv.lock agrees with pyproject.toml ({version})")
            else:
                add(
                    "ERROR",
                    "lock-desync",
                    str(lock),
                    f"uv.lock records {locked} but pyproject.toml says {version} — "
                    f"run `uv lock --upgrade-package {name}` and commit uv.lock with the bump",
                )
            return
    add("WARN", "lock-entry", str(lock), f"no package entry named {name!r} found in uv.lock")


def check_tags(repo: Path, version: str | None, dynamic: bool) -> None:
    try:
        out = subprocess.run(
            ["git", "-C", str(repo), "tag", "--list"],
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        add(
            "INFO", "git-tags", str(repo), "not a git repo or git unavailable — skipping tag checks"
        )
        return
    tagged = [(k, t) for t in out.split() if (k := version_sort_key(t)) is not None]
    if not tagged:
        add("INFO", "git-tags", str(repo), "no version-shaped tags yet (first release pending)")
        return
    latest_key, latest_tag = max(tagged, key=lambda item: item[0])
    latest_tuple = latest_key[0]
    if dynamic or version is None:
        add("OK", "git-tags", str(repo), f"latest version tag {latest_tag}")
        return
    current = release_tuple(version)
    if current == latest_tuple and version.strip().removeprefix("v") != latest_tag.strip().removeprefix("v"):
        add(
            "WARN",
            "tag-sync",
            str(repo),
            f"pyproject version {version} and latest tag {latest_tag} share a release number but "
            "differ (prerelease/post/local segment) — the tag must equal the version exactly",
        )
    elif current == latest_tuple:
        add(
            "OK",
            "tag-sync",
            str(repo),
            f"pyproject version {version} matches latest tag {latest_tag}",
        )
    elif current and current < latest_tuple:
        add(
            "ERROR",
            "tag-behind",
            str(repo),
            f"latest tag {latest_tag} is AHEAD of pyproject version {version} — "
            "a bump was forgotten or the tag was cut from the wrong commit",
        )
    else:
        add(
            "INFO",
            "tag-sync",
            str(repo),
            f"pyproject {version} > latest tag {latest_tag} (unreleased bump pending)",
        )


def _strip_yaml_comment(line: str) -> str:
    """Strip YAML `#` comments outside quotes."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                in_single = False
        else:
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch == "#" and (idx == 0 or line[idx - 1].isspace()):
                return line[:idx].rstrip()
    return line.rstrip()


def _iter_yaml_code_lines(text: str) -> list[tuple[int, str]]:
    """Return `(indent, stripped)` for structural YAML lines, skipping comments & block scalars."""
    code_lines: list[tuple[int, str]] = []
    block_indent: int | None = None
    for raw in text.splitlines():
        expanded = raw.expandtabs(2)
        stripped_raw = expanded.lstrip(" ")
        if not stripped_raw:
            continue
        indent = len(expanded) - len(stripped_raw)
        if block_indent is not None:
            if indent > block_indent:
                continue
            block_indent = None
        if stripped_raw.startswith("#"):
            continue
        cleaned = _strip_yaml_comment(expanded).lstrip(" ")
        if not cleaned:
            continue
        code_lines.append((indent, cleaned))
        bm = BLOCK_SCALAR_RE.match(cleaned)
        if bm:
            # Include any "- " list-item prefix so sibling keys at the key column are NOT skipped.
            block_indent = indent + len(bm.group(1))
    return code_lines


def _strip_all_comments(text: str) -> str:
    """Strip YAML/shell `#` comments while retaining `run:` command bodies."""
    return "\n".join(
        cleaned
        for raw in text.splitlines()
        if not raw.lstrip().startswith("#")
        and (cleaned := _strip_yaml_comment(raw))
    )


def workflow_files(repo: Path) -> list[Path]:
    wf_dir = repo / ".github" / "workflows"
    if not wf_dir.is_dir():
        return []
    return sorted(p for p in wf_dir.iterdir() if p.suffix in (".yml", ".yaml") and p.is_file())


def check_workflows(repo: Path) -> None:
    files = workflow_files(repo)
    if not files:
        add(
            "WARN",
            "workflows",
            str(repo / ".github" / "workflows"),
            "no workflows directory — no publish automation",
        )
        return
    publish_found = False
    for wf in files:
        try:
            text = wf.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            add("WARN", "workflow-read", str(wf), f"cannot read: {exc}")
            continue
        uncommented = _strip_all_comments(text)
        low = uncommented.lower()
        for hint in TOKEN_HINTS:
            if hint in uncommented:
                add(
                    "WARN",
                    "legacy-token",
                    str(wf),
                    f"references {hint} — long-lived token publishing; migrate to trusted publishing (OIDC)",
                )
        if not any(h in low for h in PUBLISH_HINTS):
            continue
        publish_found = True
        check_publish_workflow(wf, text, uncommented)
    if not publish_found:
        add(
            "WARN",
            "publish-workflow",
            str(repo / ".github" / "workflows"),
            "no publish workflow detected (no file mentions pypi / uv publish / twine upload)",
        )


def _perm_has(val: str, key: str, level: str) -> bool:
    return bool(re.search(rf"\b{re.escape(key)}\s*:\s*['\"]?{re.escape(level)}['\"]?\b", val))


def check_publish_workflow(wf: Path, text: str, uncommented: str) -> None:
    rel = str(wf)
    code_lines = _iter_yaml_code_lines(text)

    # 1. Inspect top-level sections (`on:`, `permissions:`, `jobs:`) structurally.
    dangerous_trigger = False
    has_tag_or_release_trigger = False
    has_workflow_call = False
    top_id_token_write = False
    top_contents_write = False
    has_environment = False

    # Per-job tracking for OIDC isolation and permissions.
    jobs_info: dict[str, dict[str, bool]] = {}
    section: str | None = None
    on_child_indent: int | None = None
    in_top_permissions = False
    job_indent: int | None = None
    current_job: str | None = None
    job_perm_indent: int | None = None

    for indent, line in code_lines:
        if indent == 0:
            section = None
            on_child_indent = None
            in_top_permissions = False
            job_indent = None
            current_job = None
            job_perm_indent = None

            m_on = re.match(r"^['\"]?on['\"]?\s*:(.*)$", line)
            if m_on:
                section = "on"
                rest = m_on.group(1).strip()
                if rest:
                    if re.search(r"\bpull_request_target\b", rest, re.IGNORECASE):
                        dangerous_trigger = True
                    if re.search(r"\brelease\b|\btags\s*:", rest, re.IGNORECASE):
                        has_tag_or_release_trigger = True
                    if re.search(r"\bworkflow_call\b", rest, re.IGNORECASE):
                        has_workflow_call = True
                continue

            m_perm = re.match(r"^['\"]?permissions['\"]?\s*:(.*)$", line)
            if m_perm:
                section = "permissions"
                in_top_permissions = True
                rest = m_perm.group(1).strip()
                unquoted_rest = rest.strip("'\"")
                if unquoted_rest == "write-all" or _perm_has(rest, "id-token", "write"):
                    top_id_token_write = True
                if unquoted_rest == "write-all" or _perm_has(rest, "contents", "write"):
                    top_contents_write = True
                continue

            if re.match(r"^['\"]?jobs['\"]?\s*:", line):
                section = "jobs"
                continue
            continue

        if section == "on":
            if on_child_indent is None:
                on_child_indent = indent
            if indent == on_child_indent:
                if re.match(r"^(?:-\s+)?['\"]?pull_request_target['\"]?(?:\s*:|\s*[,\]\s]|$)", line, re.IGNORECASE):
                    dangerous_trigger = True
                if re.match(r"^(?:-\s+)?['\"]?release['\"]?(?:\s*:|\s*[,\]\s]|$)", line, re.IGNORECASE):
                    has_tag_or_release_trigger = True
                if re.match(r"^(?:-\s+)?['\"]?workflow_call['\"]?(?:\s*:|\s*[,\]\s]|$)", line, re.IGNORECASE):
                    has_workflow_call = True
            if re.match(r"^tags\s*:", line):
                has_tag_or_release_trigger = True
            continue

        if section == "permissions" and in_top_permissions:
            if _perm_has(line, "id-token", "write"):
                top_id_token_write = True
            if _perm_has(line, "contents", "write"):
                top_contents_write = True
            continue

        if section == "jobs":
            if job_indent is None:
                job_indent = indent
            if indent == job_indent:
                m_job = re.match(r"^['\"]?([A-Za-z0-9_-]+)['\"]?\s*:", line)
                current_job = m_job.group(1) if m_job else None
                job_perm_indent = None
                if current_job:
                    jobs_info.setdefault(
                        current_job,
                        {"id_token_write": False, "contents_write": False, "checkout": False, "environment": False},
                    )
                continue
            if current_job is None:
                continue
            if job_perm_indent is not None and indent <= job_perm_indent:
                job_perm_indent = None
            m_jperm = re.match(r"^['\"]?permissions['\"]?\s*:(.*)$", line)
            if m_jperm:
                job_perm_indent = indent
                rest = m_jperm.group(1).strip()
                unquoted_rest = rest.strip("'\"")
                if unquoted_rest == "write-all" or _perm_has(rest, "id-token", "write"):
                    jobs_info[current_job]["id_token_write"] = True
                if unquoted_rest == "write-all" or _perm_has(rest, "contents", "write"):
                    jobs_info[current_job]["contents_write"] = True
                continue
            if job_perm_indent is not None and indent > job_perm_indent:
                if _perm_has(line, "id-token", "write"):
                    jobs_info[current_job]["id_token_write"] = True
                if _perm_has(line, "contents", "write"):
                    jobs_info[current_job]["contents_write"] = True
                continue
            if re.match(r"^['\"]?environment['\"]?\s*:", line):
                has_environment = True
                jobs_info[current_job]["environment"] = True
            for m_uses in USES_LINE_RE.finditer(line):
                if m_uses.group(2).startswith("actions/checkout"):
                    jobs_info[current_job]["checkout"] = True

    if dangerous_trigger:
        add(
            "ERROR",
            "dangerous-trigger",
            rel,
            "publish-related workflow triggered by pull_request_target — a fork PR can run with secrets/OIDC access",
        )
    if has_tag_or_release_trigger:
        add("OK", "tag-trigger", rel, "tag/release-triggered")
    else:
        add(
            "WARN",
            "tag-trigger",
            rel,
            "no tag trigger found — packages should publish on explicit version tags, not every push",
        )

    any_job_id_token = any(info["id_token_write"] for info in jobs_info.values())
    if top_id_token_write or any_job_id_token:
        add("OK", "id-token", rel, "id-token: write present (OIDC)")
    elif not any(hint in uncommented for hint in TOKEN_HINTS):
        add(
            "ERROR",
            "id-token",
            rel,
            "no `id-token: write` and no token secret — trusted publishing will fail to authenticate",
        )

    if top_id_token_write:
        add(
            "WARN",
            "oidc-isolation",
            rel,
            "`id-token: write` is set at workflow top-level permissions — scope it strictly to an isolated publish job",
        )
    for job_name, info in jobs_info.items():
        if info["id_token_write"] and info["checkout"]:
            add(
                "WARN",
                "oidc-isolation",
                rel,
                f"job `{job_name}` combines `id-token: write` with `actions/checkout` — isolate OIDC publishing in a no-checkout job",
            )

    id_token_jobs = [jn for jn, info in jobs_info.items() if info["id_token_write"]]
    ungated_id_token_jobs = [jn for jn in id_token_jobs if not jobs_info[jn]["environment"]]
    if id_token_jobs and not ungated_id_token_jobs:
        add("OK", "environment", rel, "gated environment present on OIDC publish job(s)")
    elif not id_token_jobs and has_environment:
        add("OK", "environment", rel, "gated environment present")
    else:
        detail = (
            f"OIDC publish job(s) {', '.join(ungated_id_token_jobs)} lack `environment:`"
            if ungated_id_token_jobs
            else "no `environment:` on the publish job"
        )
        add(
            "WARN",
            "environment",
            rel,
            f"{detail} — no human approval gate, and the PyPI publisher entry cannot pin one",
        )
    if has_workflow_call:
        add(
            "WARN",
            "workflow-call",
            rel,
            "publish logic behind workflow_call — PyPI validates the CALLING workflow's filename; exact-match may fail",
        )
    if top_contents_write:
        add(
            "WARN",
            "contents-write",
            rel,
            "contents: write at workflow top-level permissions — set top-level `permissions: {}` and scope `contents: write` strictly to an isolated release-notes job without `id-token: write`",
        )
    for job_name, info in jobs_info.items():
        if info["contents_write"] and info["id_token_write"]:
            add(
                "WARN",
                "contents-write",
                rel,
                f"job `{job_name}` combines `contents: write` with `id-token: write` — isolate GitHub Release creation in a separate job without OIDC publish permissions",
            )

    for _, line in code_lines:
        m_uses = USES_LINE_RE.match(line)
        if not m_uses:
            continue
        ref = m_uses.group(2)
        if ref.startswith("./"):
            continue
        if ref.startswith("docker://"):
            if not DOCKER_DIGEST_RE.search(ref):
                add(
                    "WARN",
                    "unpinned-action",
                    rel,
                    f"`{ref}` docker action is not pinned to an `@sha256:` digest",
                )
            continue
        _, _, pin = ref.partition("@")
        if not pin:
            add("WARN", "unpinned-action", rel, f"`{ref}` has no ref at all")
        elif not SHA40_RE.match(pin):
            add(
                "WARN",
                "unpinned-action",
                rel,
                f"`{ref}` pinned to a mutable ref — pin to a full 40-char commit SHA (mutable tags get hijacked)",
            )


def main() -> int:
    findings.clear()
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument(
        "--repo", type=Path, default=Path("."), help="repo root to audit (default: cwd)"
    )
    ap.add_argument("--strict", action="store_true", help="treat warnings as errors")
    args = ap.parse_args()

    repo = args.repo.resolve()
    if not repo.is_dir():
        print(f"ERROR bad-repo {repo}: not a directory", file=sys.stderr)
        return 2

    name, version, dynamic = check_pyproject(repo)
    if name and version:
        check_lock_desync(repo, name, version)
    check_tags(repo, version, dynamic)
    check_workflows(repo)

    n_err = n_warn = 0
    for level, check, path, msg in findings:
        line = f"{level} {check} {path}: {msg}"
        if level == "ERROR":
            n_err += 1
            print(line, file=sys.stderr)
        elif level == "WARN":
            n_warn += 1
            print(line, file=sys.stderr)
        else:
            print(line)
    failed = n_err + (n_warn if args.strict else 0)
    print(f"{'FAIL' if failed else 'OK'}: {n_err} error(s), {n_warn} warning(s)")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
