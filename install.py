#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Juni (inuh22)
"""Cross-platform pure-stdlib installer for FrankenPy AI coding-agent skills.

Manages a local FrankenPy checkout (preserving relative references such as
../../../GUARDRAILS.md, SOURCES.md, and NOTICE) and creates safe symlinks into
your AI coding agent's skills directory (Claude Code, Gemini CLI, OpenAI Codex,
or a custom target path). Works on Linux, macOS, and Windows with Python 3.11+
and zero third-party dependencies.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

DEFAULT_REPO_URL = "https://github.com/inuh22/FrankenPy.git"
DEFAULT_REF = "main"

VALID_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
FULL_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
VALID_SKILL_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")

AGENT_SUBDIRS: dict[str, Path] = {
    "claude": Path(".claude") / "skills",
    "gemini": Path(".gemini") / "skills",
    "codex": Path(".agents") / "skills",
    "agents": Path(".agents") / "skills",
}


class InstallerError(RuntimeError):
    """Expected user-facing or validation error."""


@dataclass(frozen=True)
class SkillCatalog:
    core: dict[str, Path]
    extensions: dict[str, Path]
    native: dict[str, Path]


def _validate_repo_url(url: str) -> str:
    if not url or url.startswith("-") or any(ord(ch) <= 32 or ord(ch) == 127 for ch in url):
        raise InstallerError(f"Invalid repository URL: {url!r}")
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise InstallerError(f"Repository URL must use https:// with a valid host: {url!r}")
    if parsed.username or parsed.password or "@" in parsed.netloc:
        raise InstallerError(f"Repository URL must not contain userinfo: {url!r}")
    return url


def _validate_ref(ref: str) -> str:
    if (
        not ref
        or not VALID_REF_RE.fullmatch(ref)
        or ".." in ref
        or "//" in ref
        or ref.startswith("/")
        or ref.endswith("/")
        or ref.endswith(".lock")
    ):
        raise InstallerError(f"Invalid git ref: {ref!r}")
    return ref


def _validate_skill_name(name: str, track: str) -> str:
    if not VALID_SKILL_RE.fullmatch(name):
        raise InstallerError(f"Invalid {track} skill name: {name!r}")
    return name


def _default_checkout_dir() -> Path:
    if os.name == "nt":
        local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
        if local_app_data:
            return Path(local_app_data) / "frankenpy"
        return Path.home() / "AppData" / "Local" / "frankenpy"
    xdg_data = os.environ.get("XDG_DATA_HOME", "").strip()
    if xdg_data:
        return Path(xdg_data) / "frankenpy"
    return Path.home() / ".local" / "share" / "frankenpy"


def _is_frankenpy_checkout(path: Path) -> bool:
    return (
        path.is_dir()
        and (path / "skills").is_dir()
        and (path / "GUARDRAILS.md").is_file()
        and (path / "SOURCES.md").is_file()
    )


def _run_git(args: list[str], *, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    git_bin = shutil.which("git")
    if not git_bin:
        raise InstallerError(
            "git is required to clone or update FrankenPy. "
            "Install git or pass --source <path-to-local-FrankenPy-checkout>."
        )
    try:
        return subprocess.run(
            [git_bin, *args],
            cwd=str(cwd) if cwd is not None else None,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise InstallerError(f"git command timed out: git {' '.join(args)}") from exc


def _clone_checkout(repo_url: str, ref: str, checkout_dir: Path, *, dry_run: bool) -> bool:
    if dry_run:
        print(f"[dry-run] clone {repo_url} (ref: {ref}) -> {checkout_dir}")
        return False

    checkout_dir.parent.mkdir(parents=True, exist_ok=True)
    if FULL_SHA_RE.fullmatch(ref):
        checkout_dir.mkdir(parents=True, exist_ok=False)
        for cmd in (
            ["init", "-q"],
            ["remote", "add", "origin", "--", repo_url],
            ["fetch", "--depth", "1", "origin", ref],
            ["checkout", "-q", "FETCH_HEAD"],
        ):
            res = _run_git(cmd, cwd=checkout_dir)
            if res.returncode != 0:
                shutil.rmtree(checkout_dir, ignore_errors=True)
                raise InstallerError(
                    f"Failed to fetch commit {ref} from {repo_url}: {res.stderr.strip() or res.stdout.strip()}"
                )
    else:
        res = _run_git(
            ["clone", "--depth", "1", "--branch", ref, "--", repo_url, str(checkout_dir)]
        )
        if res.returncode != 0:
            raise InstallerError(
                f"Failed to clone {repo_url} (ref {ref}): {res.stderr.strip() or res.stdout.strip()}"
            )

    if not _is_frankenpy_checkout(checkout_dir):
        raise InstallerError(f"Cloned repository at {checkout_dir} does not look like FrankenPy.")
    print(f"Cloned FrankenPy ({ref}) -> {checkout_dir}")
    return True


def _update_checkout(checkout_dir: Path, *, dry_run: bool) -> None:
    if dry_run:
        print(f"[dry-run] update {checkout_dir} (git pull --ff-only)")
        return
    status = _run_git(["-C", str(checkout_dir), "status", "--porcelain"])
    if status.returncode != 0:
        raise InstallerError(
            f"Cannot check git status in {checkout_dir}: {status.stderr.strip()}"
        )
    if status.stdout.strip():
        raise InstallerError(
            f"Refusing to update dirty checkout at {checkout_dir}. "
            "Commit or stash local changes first."
        )
    res = _run_git(["-C", str(checkout_dir), "pull", "--ff-only"])
    if res.returncode != 0:
        raise InstallerError(
            f"Failed to update {checkout_dir}: {res.stderr.strip() or res.stdout.strip()}"
        )
    print(f"Updated FrankenPy checkout at {checkout_dir}")


def _discover_skills(checkout_dir: Path) -> SkillCatalog:
    core: dict[str, Path] = {}
    skills_root = checkout_dir / "skills"
    if skills_root.is_dir():
        for cat in sorted(skills_root.iterdir()):
            if not cat.is_dir():
                continue
            for skill_dir in sorted(cat.iterdir()):
                if skill_dir.is_dir() and (skill_dir / "SKILL.md").is_file():
                    core[skill_dir.name] = skill_dir.resolve()

    extensions: dict[str, Path] = {}
    ext_root = checkout_dir / "extensions"
    if ext_root.is_dir():
        for skill_dir in sorted(ext_root.iterdir()):
            if skill_dir.is_dir() and (skill_dir / "SKILL.md").is_file():
                extensions[skill_dir.name] = skill_dir.resolve()

    native: dict[str, Path] = {}
    native_root = checkout_dir / "native-extensions"
    if native_root.is_dir():
        for skill_dir in sorted(native_root.iterdir()):
            if skill_dir.is_dir() and (skill_dir / "SKILL.md").is_file():
                native[skill_dir.name] = skill_dir.resolve()

    return SkillCatalog(core=core, extensions=extensions, native=native)


def _select_skills(catalog: SkillCatalog, args: argparse.Namespace) -> dict[str, Path]:
    selected: dict[str, Path] = {}

    if args.all:
        selected.update(catalog.core)
        selected.update(catalog.extensions)
        selected.update(catalog.native)
        return dict(sorted(selected.items()))

    if not args.no_core:
        selected.update(catalog.core)

    if args.with_extensions:
        selected.update(catalog.extensions)
    for raw_name in args.extension:
        name = _validate_skill_name(raw_name, "extension")
        if name not in catalog.extensions:
            avail = ", ".join(sorted(catalog.extensions)) or "(none)"
            raise InstallerError(f"Unknown extension skill {name!r}. Available: {avail}")
        selected[name] = catalog.extensions[name]

    if args.with_native:
        selected.update(catalog.native)
    for raw_name in args.native:
        name = _validate_skill_name(raw_name, "native-extension")
        if name not in catalog.native:
            avail = ", ".join(sorted(catalog.native)) or "(none)"
            raise InstallerError(f"Unknown native extension skill {name!r}. Available: {avail}")
        selected[name] = catalog.native[name]

    return dict(sorted(selected.items()))


def _resolve_target_dirs(args: argparse.Namespace) -> list[Path]:
    if args.target:
        return [Path(args.target).expanduser().resolve()]

    base = (
        Path.home().resolve()
        if args.scope == "user"
        else Path(args.project_dir).expanduser().resolve()
    )

    if args.agent == "all":
        return [
            base / AGENT_SUBDIRS["claude"],
            base / AGENT_SUBDIRS["gemini"],
            base / AGENT_SUBDIRS["agents"],
        ]

    return [base / AGENT_SUBDIRS[args.agent]]


def _resolved_symlink_target(link: Path) -> Path:
    raw = Path(os.readlink(link))
    if raw.is_absolute():
        return raw.resolve(strict=False)
    return (link.parent / raw).resolve(strict=False)


def _create_dir_symlink(dest: Path, src: Path) -> None:
    try:
        dest.symlink_to(src, target_is_directory=True)
    except OSError as exc:
        if os.name == "nt" and getattr(exc, "winerror", None) == 1314:
            raise InstallerError(
                "Windows refused to create a directory symlink (WinError 1314). "
                "Enable Windows Developer Mode (Settings -> System -> For developers), "
                "run from an elevated terminal, or install inside WSL."
            ) from exc
        raise InstallerError(f"Failed to create symlink {dest} -> {src}: {exc}") from exc


def _install_into_target(
    selected: dict[str, Path],
    target_dir: Path,
    checkout_root: Path,
    *,
    dry_run: bool,
) -> tuple[int, int, int, int]:
    installed = updated = unchanged = conflicts = 0

    if not target_dir.exists():
        if dry_run:
            print(f"[dry-run] mkdir -p {target_dir}")
        else:
            target_dir.mkdir(parents=True, exist_ok=True)

    for name, src in selected.items():
        if not src.is_relative_to(checkout_root):
            raise InstallerError(f"Refusing to symlink path outside checkout: {src}")
        dest = target_dir / name

        if dest.is_symlink():
            current = _resolved_symlink_target(dest)
            if current == src and dest.exists():
                unchanged += 1
                continue
            if current.is_relative_to(checkout_root):
                if dry_run:
                    print(f"[dry-run] update {dest} -> {src}")
                else:
                    dest.unlink()
                    _create_dir_symlink(dest, src)
                updated += 1
                continue
            print(
                f"CONFLICT: {dest} is a symlink pointing outside FrankenPy ({current}); skipping.",
                file=sys.stderr,
            )
            conflicts += 1
            continue

        if dest.exists():
            print(
                f"CONFLICT: {dest} already exists and is not a FrankenPy symlink; skipping.",
                file=sys.stderr,
            )
            conflicts += 1
            continue

        if dry_run:
            print(f"[dry-run] link {dest} -> {src}")
        else:
            _create_dir_symlink(dest, src)
        installed += 1

    return installed, updated, unchanged, conflicts


def _uninstall_from_target(
    target_dir: Path,
    checkout_root: Path,
    *,
    dry_run: bool,
) -> tuple[int, int]:
    removed = skipped = 0
    if not target_dir.is_dir():
        print(f"{target_dir}: directory does not exist (0 removed).")
        return 0, 0

    for entry in sorted(target_dir.iterdir()):
        if not entry.is_symlink():
            skipped += 1
            continue
        target = _resolved_symlink_target(entry)
        if target.is_relative_to(checkout_root):
            if dry_run:
                print(f"[dry-run] unlink {entry} (target: {target})")
            else:
                entry.unlink()
            removed += 1
        else:
            skipped += 1

    return removed, skipped


def _print_catalog(catalog: SkillCatalog, checkout_dir: Path) -> None:
    print(f"FrankenPy checkout: {checkout_dir}")
    print(f"\nCore skills ({len(catalog.core)} — installed by default):")
    for name in sorted(catalog.core):
        print(f"  - {name}")
    print(f"\nOptional extensions ({len(catalog.extensions)} — --with-extensions / --extension <name>):")
    for name in sorted(catalog.extensions):
        print(f"  - {name}")
    print(f"\nNative extensions ({len(catalog.native)} — --with-native / --native <name>):")
    for name in sorted(catalog.native):
        print(f"  - {name}")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="frankenpy-install",
        description=(
            "Install, update, or uninstall FrankenPy AI coding-agent skills via "
            "symlinks from a managed local checkout."
        ),
    )
    parser.add_argument(
        "--agent",
        choices=("agents", "codex", "claude", "gemini", "all"),
        default="agents",
        help="Target agent skill directory layout (default: agents / .agents/skills).",
    )
    parser.add_argument(
        "--scope",
        choices=("project", "user"),
        default="project",
        help="Install into the current project or user home directory (default: project).",
    )
    parser.add_argument(
        "--project-dir",
        default=".",
        help="Project root when --scope=project (default: current directory).",
    )
    parser.add_argument(
        "--target",
        help="Explicit target skills directory (overrides --agent, --scope, and --project-dir).",
    )
    parser.add_argument(
        "--source",
        help="Use an existing local FrankenPy checkout instead of cloning/updating.",
    )
    parser.add_argument(
        "--checkout-dir",
        help="Managed checkout directory (default: XDG_DATA_HOME/frankenpy or LOCALAPPDATA\\frankenpy).",
    )
    parser.add_argument(
        "--repo-url",
        default=DEFAULT_REPO_URL,
        help=f"HTTPS Git repository URL (default: {DEFAULT_REPO_URL}).",
    )
    parser.add_argument(
        "--ref",
        default=DEFAULT_REF,
        help=f"Git branch, tag, or 40-char commit SHA to clone (default: {DEFAULT_REF}).",
    )
    parser.add_argument(
        "--no-core",
        action="store_true",
        help="Do not install the 31 Core skills (useful when adding individual extensions).",
    )
    parser.add_argument(
        "--with-extensions",
        action="store_true",
        help="Also install all 7 Optional Extensions (extensions/*).",
    )
    parser.add_argument(
        "--extension",
        action="append",
        default=[],
        metavar="NAME",
        help="Install a specific optional extension skill (repeatable).",
    )
    parser.add_argument(
        "--with-native",
        action="store_true",
        help="Also install all 6 Native Extensions (native-extensions/*).",
    )
    parser.add_argument(
        "--native",
        action="append",
        default=[],
        metavar="NAME",
        help="Install a specific native-extension skill (repeatable).",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Install all 44 skills (31 Core + 7 Optional Extensions + 6 Native Extensions).",
    )
    parser.add_argument(
        "--update",
        action="store_true",
        help="Fast-forward the FrankenPy checkout (git pull --ff-only) before syncing symlinks.",
    )
    parser.add_argument(
        "--uninstall",
        action="store_true",
        help="Remove symlinks pointing into the FrankenPy checkout from the target directory.",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="List all available skills by track and exit.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Show planned actions without cloning or modifying the filesystem.",
    )
    return parser


def _resolve_checkout(args: argparse.Namespace) -> tuple[Path, bool]:
    """Return (checkout_root, checkout_available_on_disk)."""
    if args.source:
        src = Path(args.source).expanduser().resolve()
        if not _is_frankenpy_checkout(src):
            raise InstallerError(f"--source path is not a valid FrankenPy checkout: {src}")
        if args.update:
            _update_checkout(src, dry_run=args.dry_run)
        return src, True

    script_parent = Path(__file__).resolve().parent
    if not args.checkout_dir and _is_frankenpy_checkout(script_parent):
        if args.update:
            _update_checkout(script_parent, dry_run=args.dry_run)
        return script_parent, True

    checkout_dir = (
        Path(args.checkout_dir).expanduser().resolve()
        if args.checkout_dir
        else _default_checkout_dir().resolve()
    )

    if args.uninstall:
        return checkout_dir, _is_frankenpy_checkout(checkout_dir)

    if _is_frankenpy_checkout(checkout_dir):
        if args.update:
            _update_checkout(checkout_dir, dry_run=args.dry_run)
        return checkout_dir, True

    if checkout_dir.exists() and any(checkout_dir.iterdir()):
        raise InstallerError(
            f"Checkout directory already exists and is not a FrankenPy checkout: {checkout_dir}"
        )

    repo_url = _validate_repo_url(args.repo_url)
    ref = _validate_ref(args.ref)
    cloned = _clone_checkout(repo_url, ref, checkout_dir, dry_run=args.dry_run)
    return checkout_dir, cloned


def main(argv: list[str] | None = None) -> int:
    if sys.version_info < (3, 11):
        raise InstallerError("Python 3.11+ is required to run the FrankenPy installer.")

    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.source and args.checkout_dir:
        raise InstallerError("Pass either --source or --checkout-dir, not both.")
    if args.uninstall and args.list:
        raise InstallerError("Cannot combine --uninstall and --list.")

    # Always validate explicit repo-url / ref / skill-name flags up front.
    _validate_repo_url(args.repo_url)
    _validate_ref(args.ref)
    for name in args.extension:
        _validate_skill_name(name, "extension")
    for name in args.native:
        _validate_skill_name(name, "native-extension")

    checkout_root, available = _resolve_checkout(args)
    target_dirs = _resolve_target_dirs(args)

    if args.list:
        if not available:
            print(
                f"[dry-run] Checkout not yet present at {checkout_root}; "
                "re-run without --dry-run (or pass --source) to list skills."
            )
            return 0
        catalog = _discover_skills(checkout_root)
        _print_catalog(catalog, checkout_root)
        return 0

    if args.uninstall:
        total_removed = 0
        for tdir in target_dirs:
            removed, skipped = _uninstall_from_target(tdir, checkout_root, dry_run=args.dry_run)
            total_removed += removed
            prefix = "[dry-run] " if args.dry_run else ""
            print(f"{prefix}{tdir}: {removed} removed, {skipped} non-FrankenPy entries kept.")
        return 0

    if not available:
        # Dry-run before initial clone: summarize planned targets cleanly.
        for tdir in target_dirs:
            print(f"[dry-run] Would symlink selected skills from {checkout_root} into {tdir}")
        return 0

    catalog = _discover_skills(checkout_root)
    selected = _select_skills(catalog, args)
    if not selected:
        raise InstallerError("No skills selected. Remove --no-core or specify --extension/--native.")

    total_conflicts = 0
    prefix = "[dry-run] " if args.dry_run else ""
    for tdir in target_dirs:
        installed, updated, unchanged, conflicts = _install_into_target(
            selected, tdir, checkout_root, dry_run=args.dry_run
        )
        total_conflicts += conflicts
        print(
            f"{prefix}{tdir}: {installed} installed, {updated} updated, "
            f"{unchanged} unchanged, {conflicts} conflict(s) (total selected: {len(selected)})."
        )

    return 1 if total_conflicts else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except InstallerError as err:
        print(f"error: {err}", file=sys.stderr)
        raise SystemExit(2)
