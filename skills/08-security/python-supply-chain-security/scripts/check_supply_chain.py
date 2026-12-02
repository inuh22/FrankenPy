#!/usr/bin/env python3
# Adapted from paldom_python-skills/skills/python-supply-chain/scripts/check_supply_chain.py
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Paldom (see ../../../../LICENSES/MIT.txt and ../../../../NOTICE)
# FrankenPy modifications: Added PEP 751 pylock.toml detection, strict repository-slug validation
# before `gh api` calls, Python 3.11+ baseline note, and FrankenPy skill cross-reference names.
"""Read-only supply-chain posture audit for a Python repository.

Checks for the presence and basic shape of supply-chain controls: Dependabot
config, lockfile (uv.lock, pylock.toml, poetry.lock, pdm.lock, Pipfile.lock, or
hash-pinned requirements), CODEOWNERS coverage, scanning workflows, security
policy and (with --github) GitHub-side settings via the `gh` CLI. Never modifies
anything.

Usage:
    python3 check_supply_chain.py --root /path/to/repo
    python3 check_supply_chain.py --root . --github     # also query repo settings
    python3 check_supply_chain.py --root . --strict     # WARN counts as FAIL

Output: one `LEVEL check-id: detail` line per check, where LEVEL is
PASS | WARN | FAIL | NOTE, then a RESULT summary line.
Exit codes: 0 = no FAILs (WARNs allowed unless --strict), 1 = FAILs present,
2 = usage/environment error (bad root, gh missing with --github).

Python 3.11+, stdlib only. YAML/TOML are matched with conservative regexes on
purpose: no third-party parser, and a miss degrades to WARN, never a crash.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?/[A-Za-z0-9_.-]+$")
_GITHUB_CRITICAL_CODEOWNERS = frozenset({
    ".github",
    ".github/",
    "/.github",
    "/.github/",
    ".github/*",
    "/.github/*",
    ".github/**",
    "/.github/**",
    ".github/workflows",
    ".github/workflows/",
    "/.github/workflows",
    "/.github/workflows/",
    ".github/workflows/*",
    "/.github/workflows/*",
    ".github/workflows/**",
    "/.github/workflows/**",
})


def is_valid_repo_slug(slug: str) -> bool:
    if not REPO_SLUG_RE.fullmatch(slug):
        return False
    owner, name = slug.split("/", 1)
    return all(part not in (".", "..") and ".." not in part for part in (owner, name))

results: list[tuple[str, str, str]] = []  # (level, check, detail)


def report(level: str, check: str, detail: str) -> None:
    results.append((level, check, detail))


def read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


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


def strip_comments(text: str) -> str:
    return "\n".join(strip_comment(ln) for ln in text.splitlines())


def workflow_texts(root: Path) -> dict[str, str]:
    wf_dir = root / ".github" / "workflows"
    if not wf_dir.is_dir():
        return {}
    return {
        p.name: read(p)
        for p in sorted(wf_dir.iterdir())
        if p.suffix in (".yml", ".yaml") and p.is_file()
    }


def _parse_dependabot_blocks(text: str) -> list[tuple[str, str]]:
    """Split stripped dependabot.yml text into (ecosystem, block_text) pairs."""
    blocks: list[tuple[str, str]] = []
    cur_eco: str | None = None
    cur_lines: list[str] = []
    for ln in text.splitlines():
        m = re.match(r"^\s*-\s+package-ecosystem\s*:\s*[\"']?([A-Za-z-]+)", ln)
        if m:
            if cur_eco is not None:
                blocks.append((cur_eco, "\n".join(cur_lines)))
            cur_eco = m.group(1)
            cur_lines = [ln]
            continue
        if re.match(r"^\s*-\s+\S", ln) and cur_eco is not None:
            # New list item under updates: where package-ecosystem may follow on a later line
            m_next = re.match(r"^\s*-\s+directory\s*:", ln)
            if m_next:
                blocks.append((cur_eco, "\n".join(cur_lines)))
                cur_eco = ""
                cur_lines = [ln]
                continue
        if cur_eco is not None:
            if cur_eco == "":
                m_eco = re.match(r"^\s*package-ecosystem\s*:\s*[\"']?([A-Za-z-]+)", ln)
                if m_eco:
                    cur_eco = m_eco.group(1)
            cur_lines.append(ln)
    if cur_eco:
        blocks.append((cur_eco, "\n".join(cur_lines)))
    return blocks


def check_dependabot(root: Path) -> None:
    cfg = None
    for name in ("dependabot.yml", "dependabot.yaml"):
        candidate = root / ".github" / name
        if candidate.is_file():
            cfg = candidate
            break
    if cfg is None:
        renovate_candidates = (
            "renovate.json",
            ".github/renovate.json",
            ".renovaterc",
            ".renovaterc.json",
            "renovate.json5",
            ".github/renovate.json5",
        )
        for rel in renovate_candidates:
            if (root / rel).is_file():
                report(
                    "PASS",
                    "dependency-updates",
                    f"Renovate config ({rel}) present — audit pinDigest and minimumReleaseAge settings",
                )
                return
        report(
            "FAIL",
            "dependabot-config",
            ".github/dependabot.yml (or renovate.json) not found — no dependency-update automation",
        )
        return
    text = strip_comments(read(cfg))
    blocks = _parse_dependabot_blocks(text)
    ecosystems = [eco for eco, _ in blocks] or re.findall(r"package-ecosystem:\s*[\"']?([A-Za-z-]+)", text)
    if any(e in ("pip", "uv") for e in ecosystems):
        report(
            "PASS",
            "dependabot-python",
            f"{cfg.name} covers a Python ecosystem ({', '.join(sorted(set(ecosystems)))})",
        )
    else:
        report(
            "FAIL",
            "dependabot-python",
            f"{cfg.name} has no pip/uv entry (found: {sorted(set(ecosystems)) or 'none'})",
        )
    if "github-actions" in ecosystems:
        report("PASS", "dependabot-actions", "github-actions ecosystem entry present")
    else:
        report(
            "WARN",
            "dependabot-actions",
            "no github-actions entry — action versions won't get update PRs",
        )
    if blocks:
        missing_cooldown = [
            eco for eco, blk in blocks if not re.search(r"^\s*cooldown\s*:", blk, re.MULTILINE)
        ]
        missing_groups = [
            eco for eco, blk in blocks if not re.search(r"^\s*groups\s*:", blk, re.MULTILINE)
        ]
        if not missing_cooldown:
            report("PASS", "dependabot-cooldown", "cooldown configured for all ecosystem blocks")
        else:
            report(
                "WARN",
                "dependabot-cooldown",
                f"cooldown missing on ecosystem block(s): {', '.join(missing_cooldown)} — freshly published versions are adopted immediately",
            )
        if not missing_groups:
            report("PASS", "dependabot-groups", "update grouping configured for all ecosystem blocks")
        else:
            report(
                "WARN",
                "dependabot-groups",
                f"groups missing on ecosystem block(s): {', '.join(missing_groups)} — expect one PR per dependency",
            )
    else:
        if re.search(r"^\s*cooldown\s*:", text, re.MULTILINE):
            report("PASS", "dependabot-cooldown", "cooldown configured")
        else:
            report(
                "WARN",
                "dependabot-cooldown",
                "no cooldown — freshly published (possibly malicious) versions are adopted immediately",
            )
        if re.search(r"^\s*groups\s*:", text, re.MULTILINE):
            report("PASS", "dependabot-groups", "update grouping configured")
        else:
            report(
                "WARN",
                "dependabot-groups",
                "no groups — expect one PR per dependency (noise breeds auto-merge)",
            )


def _requirement_entries(text: str) -> list[str]:
    """Return logical non-comment, non-option requirement lines (joining backslash continuations)."""
    entries: list[str] = []
    buf: list[str] = []
    for raw in text.splitlines():
        line = strip_comment(raw).strip()
        if not line:
            if buf:
                entries.append(" ".join(buf))
                buf.clear()
            continue
        if line.endswith("\\"):
            buf.append(line[:-1].strip())
            continue
        buf.append(line)
        entries.append(" ".join(buf))
        buf.clear()
    if buf:
        entries.append(" ".join(buf))
    return [e for e in entries if e and not e.startswith("-")]


def check_lockfile(root: Path) -> None:
    for name in ("uv.lock", "pylock.toml", "poetry.lock", "pdm.lock", "Pipfile.lock"):
        if (root / name).is_file():
            report("PASS", "lockfile", f"{name} present")
            return
    pylocks = sorted(root.glob("pylock.*.toml"))
    if pylocks:
        report("PASS", "lockfile", f"{pylocks[0].name} (PEP 751) present")
        return
    reqs = sorted(root.glob("requirements*.txt")) + sorted(root.glob("requirements/*.txt"))
    if reqs:
        all_entries = [entry for r in reqs for entry in _requirement_entries(read(r))]
        unhashed = [e for e in all_entries if "--hash=" not in e]
        if all_entries and not unhashed:
            report("PASS", "lockfile", f"hash-pinned requirements ({reqs[0].name}, ...)")
        elif all_entries and len(unhashed) < len(all_entries):
            report(
                "WARN",
                "lockfile",
                f"requirements files are only partially hash-pinned ({len(unhashed)} of {len(all_entries)} "
                "entries lack --hash=) — substitution attacks remain possible",
            )
        else:
            report(
                "WARN",
                "lockfile",
                "requirements files found but without --hash pins — "
                "substitution attacks are invisible",
            )
        return
    report(
        "FAIL",
        "lockfile",
        "no lockfile (uv.lock/pylock.toml/poetry.lock/pdm.lock/requirements) — "
        "the dependency set is unpinned; fix via packaging setup first",
    )


def _strip_yaml_block_scalars(text: str) -> str:
    """Strip YAML comments and block-scalar bodies (`run: |`, etc.) for structural checks."""
    block_re = re.compile(r"^(\s*(?:-\s+)?)[^#:\n\"']+:\s*[|>][+-]?\d*[+-]?\s*(?:#.*)?$")
    out: list[str] = []
    scalar_indent: int | None = None
    for raw in text.splitlines():
        if scalar_indent is not None:
            if not raw.strip():
                continue
            ind = len(raw) - len(raw.lstrip(" "))
            if ind > scalar_indent:
                continue
            scalar_indent = None
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        out.append(strip_comments(raw))
        m = block_re.match(raw)
        if m:
            scalar_indent = len(m.group(1))
    return "\n".join(out)


def check_codeowners(root: Path) -> None:
    for rel in (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"):
        path = root / rel
        if path.is_file():
            text = read(path)
            parsed_rules: list[tuple[str, bool]] = []
            for ln in text.splitlines():
                code = ln.split("#", 1)[0].strip()
                if not code:
                    continue
                parts = code.split()
                pattern = parts[0]
                owners = parts[1:]
                has_valid_owner = any(
                    tok.startswith("@") or ("@" in tok and "." in tok.split("@", 1)[1])
                    for tok in owners
                )
                parsed_rules.append((pattern, has_valid_owner))
            github_indices = [
                i for i, (r, has_owner) in enumerate(parsed_rules)
                if r in _GITHUB_CRITICAL_CODEOWNERS and has_owner
            ]
            catchall_indices = [
                i for i, (r, _) in enumerate(parsed_rules)
                if r in ("*", "**", "/*", "/**")
            ]
            overridden_by_star = bool(
                github_indices and catchall_indices and catchall_indices[-1] > github_indices[-1]
            )
            if github_indices and not overridden_by_star:
                report("PASS", "codeowners", f"{rel} present and covers .github/ or .github/workflows/")
            elif overridden_by_star:
                report(
                    "WARN",
                    "codeowners-order",
                    "catch-all '*' appears AFTER /.github/ rule — CODEOWNERS is "
                    "last-match-wins, so it overrides /.github/ workflow protection",
                )
            else:
                report(
                    "WARN",
                    "codeowners",
                    f"{rel} present but no valid owner rule covering /.github/ or /.github/workflows/ — whoever edits "
                    "workflows or dependabot.yml bypasses every other control",
                )
            if catchall_indices and catchall_indices[-1] == len(parsed_rules) - 1 and len(parsed_rules) > 1 and not overridden_by_star:
                report(
                    "WARN",
                    "codeowners-order",
                    "catch-all '*' is the LAST rule — CODEOWNERS is "
                    "last-match-wins, so it overrides every specific rule above",
                )
            return
    report(
        "WARN",
        "codeowners",
        "no CODEOWNERS file — no mandatory review for automation-defining paths",
    )


def check_workflows(root: Path) -> None:
    raw_flows = workflow_texts(root)
    flows_all = {name: strip_comments(text) for name, text in raw_flows.items()}
    flows_struct = {name: _strip_yaml_block_scalars(text) for name, text in raw_flows.items()}
    joined_all = "\n".join(flows_all.values())
    joined_struct = "\n".join(flows_struct.values())
    if "codeql-action" in joined_struct:
        report("PASS", "codeql", "CodeQL workflow present")
    else:
        report(
            "WARN",
            "codeql",
            "no CodeQL workflow — OK only if code scanning 'default setup' is "
            "enabled in repo settings (verify with --github)",
        )
    if re.search(r"gitleaks|trufflehog", joined_all, re.IGNORECASE):
        report("PASS", "secret-scan-ci", "CI secret-scan backstop present")
    else:
        report(
            "WARN",
            "secret-scan-ci",
            "no gitleaks/trufflehog workflow — GitHub push protection alone "
            "covers only high-confidence patterns",
        )
    if re.search(r"\b(?:pip-audit|osv-scanner)\b", joined_all):
        report("PASS", "dep-audit", "dependency vulnerability scanner (pip-audit/osv-scanner) present in workflows")
    else:
        report(
            "WARN",
            "dep-audit",
            "no pip-audit or osv-scanner workflow step found — locked dependencies are not scanned for CVEs in CI",
        )
    if "scorecard-action" in joined_struct:
        report("PASS", "scorecard", "OpenSSF Scorecard workflow present")
    else:
        report("NOTE", "scorecard", "no Scorecard workflow (optional posture dashboard)")
    if re.search(
        r"attest-build-provenance|attest-sbom|actions/attest@|cyclonedx|anchore/sbom-action",
        joined_all,
    ):
        report("PASS", "sbom-provenance", "SBOM/attestation step found in workflows")
    else:
        report(
            "NOTE",
            "sbom-provenance",
            "no SBOM/attestation step in workflows (optional; relevant at release)",
        )
    unpinned = []
    uses_re = re.compile(
        r"(?:^\s*(?:-\s*)?|\{\s*|,\s*)['\"]?uses['\"]?\s*:\s*(['\"]?)([^'\"#\s,}]+)\1",
        re.MULTILINE,
    )
    docker_digest_re = re.compile(r"@sha256:([0-9a-fA-F]{64})$")
    for name, text in flows_struct.items():
        for m in uses_re.finditer(text):
            ref = m.group(2)
            if ref.startswith("./"):
                continue
            if ref.startswith("docker://"):
                dm = docker_digest_re.search(ref)
                if not dm or set(dm.group(1)) == {"0"}:
                    unpinned.append(f"{name}:{ref}")
                continue
            action, sep, pin = ref.partition("@")
            if not sep or not re.fullmatch(r"[0-9a-fA-F]{40}", pin):
                unpinned.append(f"{name}:{ref}")
    if unpinned:
        report(
            "NOTE",
            "action-pinning",
            f"{len(unpinned)} action ref(s) not pinned to a 40-char SHA or docker digest "
            f"(e.g. {unpinned[0]}) — see python-ci-github-actions for pinning policy",
        )


def _strip_dockerfile_heredocs(text: str) -> str:
    """Strip BuildKit heredoc bodies (`<<EOF ... EOF`) so embedded lines aren't parsed as instructions."""
    out: list[str] = []
    end_marker: str | None = None
    heredoc_re = re.compile(r"<<-?['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?")
    for ln in text.splitlines():
        if end_marker is not None:
            if ln.strip() == end_marker:
                end_marker = None
            continue
        out.append(ln)
        m = heredoc_re.search(ln)
        if m:
            end_marker = m.group(1)
    return "\n".join(out)


def check_dockerfile(root: Path) -> None:
    dockerfile = root / "Dockerfile"
    if not dockerfile.is_file():
        return
    text = _strip_dockerfile_heredocs(strip_comments(read(dockerfile)))
    from_matches = list(
        re.finditer(
            r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?",
            text,
            re.MULTILINE | re.IGNORECASE,
        )
    )
    stage_aliases: set[str] = set()
    unpinned_bases: list[str] = []
    digest_re = re.compile(r"@sha256:([0-9a-fA-F]{64})$")
    for m in from_matches:
        img = m.group(1).strip()
        alias = m.group(2).strip().lower() if m.group(2) else None
        dm = digest_re.search(img)
        has_valid_digest = bool(dm and set(dm.group(1)) != {"0"})
        if img.lower() != "scratch" and img.lower() not in stage_aliases and not has_valid_digest:
            unpinned_bases.append(img)
        if alias:
            stage_aliases.add(alias)
    if unpinned_bases:
        report(
            "NOTE",
            "dockerfile-base-pin",
            f"Dockerfile base image(s) not pinned by valid @sha256 digest (e.g. {unpinned_bases[0]})",
        )
    else:
        report("PASS", "dockerfile-base-pin", "Dockerfile base images pinned by @sha256 digest")

    # Inspect USER strictly in the final runtime stage (after the last FROM instruction).
    final_stage_text = text[from_matches[-1].end() :] if from_matches else text
    users = [
        m.group(1).strip().lower()
        for m in re.finditer(r"^\s*USER\s+(\S+)", final_stage_text, re.MULTILINE | re.IGNORECASE)
    ]
    final_uid = users[-1].split(":", 1)[0] if users else ""
    is_root_uid = final_uid == "root" or (final_uid.isascii() and final_uid.isdigit() and int(final_uid) == 0)
    if not users or is_root_uid:
        report(
            "WARN",
            "dockerfile-user",
            "Dockerfile final stage runs as root (missing non-root USER instruction) — add a dedicated non-root USER",
        )
    else:
        report("PASS", "dockerfile-user", f"Dockerfile final stage switches to non-root USER ({users[-1]})")

    if not (root / ".dockerignore").is_file():
        report(
            "WARN",
            "dockerignore",
            "Dockerfile present without .dockerignore — .env, .git, and caches may leak into image build context",
        )
    else:
        report("PASS", "dockerignore", ".dockerignore present")


def check_misc(root: Path) -> None:
    if any(
        (root / p).is_file() for p in ("SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md")
    ):
        report("PASS", "security-policy", "SECURITY.md present")
    else:
        report(
            "WARN",
            "security-policy",
            "no SECURITY.md — no documented way to report a vulnerability",
        )
    pyproject = root / "pyproject.toml"
    if pyproject.is_file() and re.search(
        r"^\s*exclude-newer\s*=", strip_comments(read(pyproject)), re.MULTILINE
    ):
        report("PASS", "freshness-window", "[tool.uv] exclude-newer configured")
    else:
        report(
            "NOTE",
            "freshness-window",
            "no [tool.uv] exclude-newer — resolver has no freshness buffer "
            "against just-published packages (optional, uv projects)",
        )


def gh_json(args: list[str], cwd: Path | None = None) -> tuple[int, dict | list | None]:
    try:
        proc = subprocess.run(
            ["gh", *args],
            capture_output=True,
            text=True,
            timeout=30,
            cwd=str(cwd) if cwd else None,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, {"error": str(exc)}
    if proc.returncode != 0:
        return proc.returncode, None
    try:
        return 0, json.loads(proc.stdout) if proc.stdout.strip() else {}
    except ValueError:
        return 0, {}


def check_github(root: Path) -> bool:
    """Return True if GitHub checks could run, False if gh CLI is missing."""
    if shutil.which("gh") is None:
        return False
    rc, view = gh_json(
        ["repo", "view", "--json", "nameWithOwner"], cwd=root
    )  # the audited root, not the shell cwd
    if rc != 0 or not isinstance(view, dict) or "nameWithOwner" not in view:
        report(
            "WARN",
            "github-repo",
            "could not resolve the GitHub repo via `gh repo view` "
            "(not a GitHub remote, or gh unauthenticated) — skipping API checks",
        )
        return True
    repo = str(view["nameWithOwner"])
    if not is_valid_repo_slug(repo):
        report(
            "FAIL",
            "github-repo",
            f"unexpected repository identifier from `gh repo view`: {repo!r} — aborting API checks",
        )
        return True
    rc, data = gh_json(["api", f"repos/{repo}"])
    sec = (data or {}).get("security_and_analysis") or {} if isinstance(data, dict) else {}
    for key, check in (
        ("secret_scanning", "gh-secret-scanning"),
        ("secret_scanning_push_protection", "gh-push-protection"),
    ):
        status = (sec.get(key) or {}).get("status")
        if status == "enabled":
            report("PASS", check, f"{key} enabled")
        elif status == "disabled":
            report("FAIL", check, f"{key} disabled — enable it (free on public repos)")
        else:
            report("WARN", check, f"{key} state unknown (insufficient token scope or licensing)")
    rc, _ = gh_json(["api", f"repos/{repo}/vulnerability-alerts"])
    if rc == 0:
        report("PASS", "gh-dependabot-alerts", "Dependabot alerts enabled")
    else:
        report(
            "FAIL",
            "gh-dependabot-alerts",
            "Dependabot alerts disabled or not visible — enable with "
            f"`gh api -X PUT repos/{repo}/vulnerability-alerts`",
        )
    rc, setup = gh_json(["api", f"repos/{repo}/code-scanning/default-setup"])
    if rc == 0 and isinstance(setup, dict) and setup.get("state") == "configured":
        report("PASS", "gh-codeql-default", "code scanning default setup configured")
    elif rc == 0:
        report(
            "WARN",
            "gh-codeql-default",
            "code scanning default setup not configured (fine if an advanced "
            "CodeQL workflow exists)",
        )
    else:
        report(
            "WARN",
            "gh-codeql-default",
            "could not query code-scanning setup (licensing/permissions)",
        )
    return True


def main() -> int:
    results.clear()
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument(
        "--root", type=Path, default=Path.cwd(), help="repository root to audit (default: cwd)"
    )
    ap.add_argument(
        "--github", action="store_true", help="also query GitHub-side settings via the gh CLI"
    )
    ap.add_argument("--strict", action="store_true", help="treat WARN as FAIL for the exit code")
    args = ap.parse_args()

    root = args.root.resolve()
    if not root.is_dir():
        print(f"ERROR root: {root} is not a directory", file=sys.stderr)
        return 2

    check_dependabot(root)
    check_lockfile(root)
    check_codeowners(root)
    check_workflows(root)
    check_dockerfile(root)
    check_misc(root)
    gh_missing = False
    if args.github:
        gh_missing = not check_github(root)

    order = {"FAIL": 0, "WARN": 1, "NOTE": 2, "PASS": 3}
    for level, check, detail in sorted(results, key=lambda r: order[r[0]]):
        print(f"{level} {check}: {detail}")
    counts = {lvl: sum(1 for r in results if r[0] == lvl) for lvl in order}
    failing = counts["FAIL"] + (counts["WARN"] if args.strict else 0)
    print(
        f"RESULT: {counts['FAIL']} fail, {counts['WARN']} warn, "
        f"{counts['NOTE']} note, {counts['PASS']} pass"
    )
    if gh_missing:
        print(
            "ERROR github-checks: gh CLI not found on PATH (needed for --github)",
            file=sys.stderr,
        )
        return 2
    return 1 if failing else 0


if __name__ == "__main__":
    sys.exit(main())
