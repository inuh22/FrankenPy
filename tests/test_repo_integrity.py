# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Juni (inuh22)
"""Repository-wide metadata, link, AST, licensing, and hygiene tests."""

from __future__ import annotations

import ast
import re
import textwrap
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
PY_BLOCK_RE = re.compile(r"```(?:python|py)\n(.*?)```", re.DOTALL)
FRONTMATTER_RE = re.compile(r"^---\n(.*?)\n---\n", re.DOTALL)
STALE_APACHE_MOD_RE = re.compile(r"Apache-2\.0\s+§4\s+Modification\s+Notice")

SECRET_PATTERNS = (
    ("aws_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("gh_pat", re.compile(r"gh[pousr]_[A-Za-z0-9_]{36,}")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("stripe_key", re.compile(r"sk_(?:live|test)_[0-9a-zA-Z]{24,}")),
)

PERSONAL_PATH_RE = re.compile(
    r"(?:(?<![A-Za-z0-9._-])/(?:home|Users)/[A-Za-z0-9._-]+(?:/|\b)"
    r"|[A-Za-z]:\\{1,2}Users\\{1,2}[A-Za-z0-9._-]+(?:\\|\b))"
)


def _iter_repo_files() -> list[Path]:
    return sorted(
        p
        for p in REPO_ROOT.rglob("*")
        if p.is_file() and ".git" not in p.parts and "__pycache__" not in p.parts
    )


def _iter_markdown_files() -> list[Path]:
    return [p for p in _iter_repo_files() if p.suffix == ".md"]


class TestRepoMetadataAndLinks(unittest.TestCase):
    """Validate skill inventory, YAML frontmatter, internal links, and Python AST."""

    def test_expected_skill_and_script_counts(self) -> None:
        skill_files = [p for p in _iter_markdown_files() if p.name == "SKILL.md"]
        core = [p for p in skill_files if p.relative_to(REPO_ROOT).parts[0] == "skills"]
        native = [p for p in skill_files if p.relative_to(REPO_ROOT).parts[0] == "native-extensions"]
        ext = [p for p in skill_files if p.relative_to(REPO_ROOT).parts[0] == "extensions"]
        scripts = [
            p
            for p in _iter_repo_files()
            if p.suffix == ".py" and "scripts" in p.relative_to(REPO_ROOT).parts
        ]
        self.assertEqual(len(skill_files), 41)
        self.assertEqual(len(core), 31)
        self.assertEqual(len(native), 5)
        self.assertEqual(len(ext), 5)
        self.assertEqual(len(scripts), 11)

    def test_all_skill_frontmatters_are_valid_and_unique(self) -> None:
        seen_names: dict[str, Path] = {}
        skill_files = [p for p in _iter_markdown_files() if p.name == "SKILL.md"]
        for smd in skill_files:
            rel = smd.relative_to(REPO_ROOT)
            text = smd.read_text(encoding="utf-8")
            match = FRONTMATTER_RE.match(text)
            self.assertIsNotNone(match, f"Missing YAML frontmatter in {rel}")
            assert match is not None
            fm = match.group(1)
            name_match = re.search(r"^name:\s*['\"]?([^\s'\"]+)['\"]?\s*$", fm, re.MULTILINE)
            desc_match = re.search(r"^description:\s*(.+)$", fm, re.MULTILINE)
            self.assertIsNotNone(name_match, f"Missing name field in {rel}")
            self.assertIsNotNone(desc_match, f"Missing description field in {rel}")
            assert name_match is not None
            name = name_match.group(1)
            self.assertEqual(name, smd.parent.name, f"Skill name {name!r} != directory {smd.parent.name!r}")
            self.assertNotIn(name, seen_names, f"Duplicate skill name {name!r}")
            seen_names[name] = rel

    def test_no_broken_local_markdown_links(self) -> None:
        broken: list[tuple[str, str]] = []
        for mf in _iter_markdown_files():
            text = mf.read_text(encoding="utf-8")
            stripped = re.sub(r"```.*?```", "", text, flags=re.DOTALL)
            stripped = re.sub(r"`[^`]*`", "", stripped)
            for match in LINK_RE.finditer(stripped):
                target = match.group(1).strip().split()[0]
                if target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                path_part = target.split("#", 1)[0]
                if not path_part:
                    continue
                resolved = (mf.parent / path_part).resolve()
                if not resolved.exists():
                    broken.append((str(mf.relative_to(REPO_ROOT)), target))
        self.assertEqual(broken, [], f"Broken local Markdown links: {broken}")

    def test_all_python_code_blocks_parse_on_311_and_current_python(self) -> None:
        failures: list[tuple[str, int, str]] = []
        for mf in _iter_markdown_files():
            text = mf.read_text(encoding="utf-8")
            for idx, match in enumerate(PY_BLOCK_RE.finditer(text), 1):
                code = textwrap.dedent(match.group(1))
                for label, kwargs in (("current", {}), ("3.11", {"feature_version": (3, 11)})):
                    try:
                        ast.parse(code, **kwargs)
                    except SyntaxError as exc:
                        failures.append((str(mf.relative_to(REPO_ROOT)), idx, f"{label}: {exc}"))
        self.assertEqual(failures, [], f"Python code block syntax errors: {failures}")


class TestLicensingAndHygiene(unittest.TestCase):
    """Validate licensing governance, F-03 regression guard, and repository hygiene."""

    def test_required_governance_and_license_files_exist(self) -> None:
        required = (
            "LICENSE",
            "NOTICE",
            "SOURCES.md",
            "GUARDRAILS.md",
            "README.md",
            "SECURITY.md",
            "CONTRIBUTING.md",
            "LICENSES/MIT.txt",
            "LICENSES/Apache-2.0.txt",
            "native-extensions/LICENSE",
            ".github/workflows/ci.yml",
            "docs/AGENT_SMOKE_TESTS.md",
        )
        for rel in required:
            self.assertTrue((REPO_ROOT / rel).is_file(), f"Missing required file: {rel}")

    def test_no_stale_apache_modification_notices_in_mit_skills(self) -> None:
        stale: list[str] = []
        for f in _iter_repo_files():
            rel = str(f.relative_to(REPO_ROOT))
            if rel in ("CONTRIBUTING.md",) or rel.startswith("tests/"):
                continue
            text = f.read_text(encoding="utf-8", errors="replace")
            if STALE_APACHE_MOD_RE.search(text):
                stale.append(rel)
        self.assertEqual(stale, [], f"Stale Apache-2.0 §4 Modification Notice found in: {stale}")

    def test_exact_41_apache_20_spdx_files(self) -> None:
        spdx_decl_re = re.compile(r"^(?:#\s*|[_*])SPDX-License-Identifier:\s*Apache-2\.0\b", re.MULTILINE)
        apache_files = []
        for f in _iter_repo_files():
            rel = str(f.relative_to(REPO_ROOT))
            if rel.startswith("tests/"):
                continue
            text = f.read_text(encoding="utf-8", errors="replace")
            if spdx_decl_re.search(text):
                apache_files.append(rel)
        self.assertEqual(len(apache_files), 41, f"Expected 41 Apache-2.0 files, found {len(apache_files)}")

    def test_no_binaries_personal_paths_or_secrets(self) -> None:
        binaries: list[str] = []
        personal_paths: list[tuple[str, str]] = []
        secrets: list[tuple[str, str]] = []
        for f in _iter_repo_files():
            rel = str(f.relative_to(REPO_ROOT))
            raw = f.read_bytes()
            if b"\x00" in raw:
                binaries.append(rel)
                continue
            text = raw.decode("utf-8", errors="replace")
            match = PERSONAL_PATH_RE.search(text)
            if match:
                personal_paths.append((rel, match.group(0)))
            if not rel.startswith("tests/"):
                for name, pat in SECRET_PATTERNS:
                    if pat.search(text):
                        secrets.append((rel, name))
        self.assertEqual(binaries, [], f"Unexpected binary files: {binaries}")
        self.assertEqual(personal_paths, [], f"Personal paths found: {personal_paths}")
        self.assertEqual(secrets, [], f"Potential secrets found: {secrets}")

    def test_personal_path_detector_catches_common_home_directories(self) -> None:
        linux_home = "/".join(["", "home", "alice", "projects", "repo"])
        macos_home = "/".join(["", "Users", "bob", "Documents", "repo"])
        windows_home = "\\".join(["C:", "Users", "carol", "code"])
        for sample in (linux_home, macos_home, windows_home):
            with self.subTest(sample=sample):
                self.assertIsNotNone(PERSONAL_PATH_RE.search(f"path = {sample!r}"))
        self.assertIsNone(PERSONAL_PATH_RE.search("/path/to/FrankenPy/skills/01-fundamentals"))


if __name__ == "__main__":
    unittest.main()
