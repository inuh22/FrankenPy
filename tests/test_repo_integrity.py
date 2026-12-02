# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Juni (inuh22)
"""Repository-wide metadata, link, AST, licensing, and hygiene tests."""

from __future__ import annotations

import ast
import re
import tempfile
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
    ("gh_pat", re.compile(r"gh[pousr]_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{22,}")),
    ("pypi_token", re.compile(r"pypi-[A-Za-z0-9_-]{32,}")),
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


_YAML_KEY_RE = re.compile(r"^([A-Za-z0-9_-]+):(?:\s*(.*))?$")
_SKILL_SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
_YAML_PLAIN_FORBIDDEN_START = frozenset("[{*&%!@`,]}")


def _parse_yaml_scalar(raw: str, line_no: int) -> str:
    val = raw.strip()
    if not val:
        return ""
    if val[0] == '"':
        chars: list[str] = []
        i = 1
        closed = False
        escapes = {'"': '"', "\\": "\\", "n": "\n", "t": "\t", "r": "\r", "/": "/"}
        while i < len(val):
            ch = val[i]
            if ch == "\\":
                if i + 1 >= len(val):
                    raise ValueError(f"Line {line_no}: trailing backslash in double-quoted YAML scalar")
                nxt = val[i + 1]
                chars.append(escapes.get(nxt, nxt))
                i += 2
            elif ch == '"':
                closed = True
                i += 1
                break
            else:
                chars.append(ch)
                i += 1
        if not closed:
            raise ValueError(f"Line {line_no}: unclosed double-quoted YAML scalar")
        trailing = val[i:].strip()
        if trailing and not trailing.startswith("#"):
            raise ValueError(f"Line {line_no}: unexpected trailing text after double-quoted scalar: {trailing!r}")
        return "".join(chars)
    if val[0] == "'":
        chars = []
        i = 1
        closed = False
        while i < len(val):
            if val[i] == "'":
                if i + 1 < len(val) and val[i + 1] == "'":
                    chars.append("'")
                    i += 2
                else:
                    closed = True
                    i += 1
                    break
            else:
                chars.append(val[i])
                i += 1
        if not closed:
            raise ValueError(f"Line {line_no}: unclosed single-quoted YAML scalar")
        trailing = val[i:].strip()
        if trailing and not trailing.startswith("#"):
            raise ValueError(f"Line {line_no}: unexpected trailing text after single-quoted scalar: {trailing!r}")
        return "".join(chars)
    # Strip inline comment on plain scalar (" #...")
    comment_idx = val.find(" #")
    if comment_idx != -1:
        val = val[:comment_idx].rstrip()
    if not val:
        return ""
    if val[0] in _YAML_PLAIN_FORBIDDEN_START:
        raise ValueError(f"Line {line_no}: plain YAML scalar starts with indicator {val[0]!r}: {val!r}")
    if ": " in val or val.endswith(":"):
        raise ValueError(f"Line {line_no}: unquoted colon-space in plain YAML scalar: {val!r}")
    return val


def _parse_yaml_frontmatter(fm: str) -> dict[str, object]:
    """Strict pure-stdlib YAML 1.2 subset parser for SKILL.md frontmatter."""
    lines = fm.splitlines()
    n = len(lines)

    def _parse_mapping(start: int, base_indent: int) -> tuple[dict[str, object], int]:
        mapping: dict[str, object] = {}
        i = start
        while i < n:
            raw_line = lines[i]
            if not raw_line.strip() or raw_line.lstrip().startswith("#"):
                i += 1
                continue
            leading = raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]
            if "\t" in leading:
                raise ValueError(f"Line {i + 1}: tabs are forbidden in YAML indentation")
            indent = len(leading)
            if indent < base_indent:
                break
            if indent > base_indent:
                raise ValueError(f"Line {i + 1}: unexpected indentation {indent} > {base_indent}")
            m = _YAML_KEY_RE.match(raw_line[indent:])
            if not m:
                raise ValueError(f"Line {i + 1}: malformed YAML mapping entry: {raw_line!r}")
            key = m.group(1)
            if key in mapping:
                raise ValueError(f"Line {i + 1}: duplicate YAML key {key!r}")
            rest = (m.group(2) or "").strip()
            i += 1
            if rest in (">", ">-", ">+", "|", "|-", "|+"):
                block_lines: list[str] = []
                block_indent: int | None = None
                while i < n:
                    bl = lines[i]
                    if not bl.strip():
                        block_lines.append("")
                        i += 1
                        continue
                    bl_lead = bl[: len(bl) - len(bl.lstrip(" \t"))]
                    if "\t" in bl_lead:
                        raise ValueError(f"Line {i + 1}: tabs are forbidden in YAML block scalar")
                    bl_indent = len(bl_lead)
                    if bl_indent <= base_indent:
                        break
                    if block_indent is None:
                        block_indent = bl_indent
                    elif bl_indent < block_indent:
                        raise ValueError(f"Line {i + 1}: inconsistent block scalar indentation")
                    block_lines.append(bl[block_indent:])
                    i += 1
                if not any(line.strip() for line in block_lines):
                    raise ValueError(f"Key {key!r}: empty YAML block scalar")
                if rest.startswith(">"):
                    # Preserve paragraph breaks on blank lines while folding adjacent non-empty lines.
                    paragraphs: list[str] = []
                    cur_para: list[str] = []
                    for bl_text in block_lines:
                        if not bl_text.strip():
                            if cur_para:
                                paragraphs.append(" ".join(cur_para))
                                cur_para = []
                        else:
                            cur_para.append(bl_text.strip())
                    if cur_para:
                        paragraphs.append(" ".join(cur_para))
                    mapping[key] = "\n\n".join(paragraphs)
                else:
                    mapping[key] = "\n".join(block_lines).strip()
            elif rest == "":
                # Nested mapping or sequence (YAML allows sequences indented == base_indent)
                j = i
                while j < n and (not lines[j].strip() or lines[j].lstrip().startswith("#")):
                    j += 1
                if j >= n:
                    mapping[key] = None
                    i = j
                    continue
                next_lead = lines[j][: len(lines[j]) - len(lines[j].lstrip(" \t"))]
                if "\t" in next_lead:
                    raise ValueError(f"Line {j + 1}: tabs are forbidden in YAML indentation")
                child_indent = len(next_lead)
                if child_indent >= base_indent and lines[j][child_indent:].startswith("- "):
                    seq: list[str] = []
                    i = j
                    while i < n:
                        sl = lines[i]
                        if not sl.strip() or sl.lstrip().startswith("#"):
                            i += 1
                            continue
                        sl_lead = sl[: len(sl) - len(sl.lstrip(" \t"))]
                        if "\t" in sl_lead:
                            raise ValueError(f"Line {i + 1}: tabs are forbidden in YAML sequence")
                        sl_indent = len(sl_lead)
                        if sl_indent < child_indent:
                            break
                        if sl_indent == child_indent and not sl[sl_indent:].startswith("- "):
                            break
                        if sl_indent != child_indent:
                            raise ValueError(f"Line {i + 1}: malformed YAML sequence item: {sl!r}")
                        seq.append(_parse_yaml_scalar(sl[sl_indent + 2 :], i + 1))
                        i += 1
                    mapping[key] = seq
                elif child_indent <= base_indent:
                    mapping[key] = None
                    i = j
                else:
                    nested, i = _parse_mapping(j, child_indent)
                    mapping[key] = nested
            else:
                mapping[key] = _parse_yaml_scalar(rest, i)
        return mapping, i

    result, end_idx = _parse_mapping(0, 0)
    if end_idx != n:
        raise ValueError(f"Unconsumed YAML lines starting at line {end_idx + 1}")
    return result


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
        # Phase 5 final architecture: 44 total skills (31 core, 6 native, 7 ext) and 11 scripts.
        self.assertEqual(len(skill_files), 44)
        self.assertEqual(len(core), 31)
        self.assertEqual(len(native), 6)
        self.assertEqual(len(ext), 7)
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
            try:
                parsed = _parse_yaml_frontmatter(match.group(1))
            except ValueError as exc:
                self.fail(f"Invalid YAML frontmatter in {rel}: {exc}")
            name = parsed.get("name")
            desc = parsed.get("description")
            self.assertIsInstance(name, str, f"Missing/non-string name in {rel}")
            self.assertIsInstance(desc, str, f"Missing/non-string description in {rel}")
            assert isinstance(name, str) and isinstance(desc, str)
            self.assertTrue(name.strip(), f"Empty name in {rel}")
            self.assertRegex(name, _SKILL_SLUG_RE, f"Invalid skill slug {name!r} in {rel}")
            self.assertGreaterEqual(len(desc.strip()), 20, f"Description too short in {rel}")
            self.assertLessEqual(len(desc.strip()), 1024, f"Description too long in {rel}")
            self.assertIn("use when", desc.lower(), f"Description missing 'Use when' trigger in {rel}")
            self.assertEqual(name, smd.parent.name, f"Skill name {name!r} != directory {smd.parent.name!r}")
            self.assertNotIn(name, seen_names, f"Duplicate skill name {name!r}")
            seen_names[name] = rel

    def test_pure_stdlib_yaml_frontmatter_parser_rejects_malformed_yaml(self) -> None:
        bad_samples = [
            "name: a\nname: b\ndescription: duplicate key",
            "name: a\n\tdescription: tab indent",
            "name: a\ndescription: unquoted: colon trap",
            'name: a\ndescription: "unclosed quote',
            'name: a\ndescription: "hello" trailing "junk"',
            "name: a\ndescription: 'hello' trailing 'junk'",
            "name: a\ndescription: [unclosed flow list",
            "name: a\ndescription: *undefined_alias",
            "name: a\ndescription: %directive_prefix",
            "name: a\ndescription: &anchor_prefix",
            "name: a\ndescription: >-\n\n",
            "name: a\nnot_a_key_value_line",
        ]
        for sample in bad_samples:
            with self.assertRaises(ValueError, msg=f"Expected ValueError for:\n{sample}"):
                _parse_yaml_frontmatter(sample)

        # Valid YAML 1.2 edge cases must parse cleanly
        parsed = _parse_yaml_frontmatter(
            'name: demo\n'
            'escaped: "trailing backslash\\\\" # inline comment\n'
            'plain: value text # stripped comment\n'
            'tags:\n'
            '- alpha\n'
            '- beta\n'
            'next_key: ok\n'
            'folded: >-\n'
            '  line one\n'
            '  line two\n'
            '\n'
            '  para two\n'
        )
        self.assertEqual(parsed["escaped"], "trailing backslash\\")
        self.assertEqual(parsed["plain"], "value text")
        self.assertEqual(parsed["tags"], ["alpha", "beta"])
        self.assertEqual(parsed["next_key"], "ok")
        self.assertEqual(parsed["folded"], "line one line two\n\npara two")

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
                if not resolved.exists() or not resolved.is_relative_to(REPO_ROOT):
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
            "install.py",
            "install.sh",
            "SECURITY.md",
            "CONTRIBUTING.md",
            "LICENSES/MIT.txt",
            "LICENSES/Apache-2.0.txt",
            "native-extensions/LICENSE",
            ".github/workflows/ci.yml",
            ".github/dependabot.yml",
            ".github/CODEOWNERS",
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
        expected_apache = {
            "GUARDRAILS.md",
            "extensions/python-fips-140-3-audit/SKILL.md",
            "extensions/python-fips-140-3-audit/references/binary-inspection.md",
            "extensions/python-fips-140-3-audit/references/fips-140-3-and-openssl.md",
            "extensions/python-fips-140-3-audit/references/fips-primer.md",
            "extensions/python-fips-140-3-audit/references/native-crypto.md",
            "extensions/python-fips-140-3-audit/references/python-audit.md",
            "extensions/python-fips-140-3-audit/references/trust-store.md",
            "extensions/python-fips-140-3-audit/references/weak-crypto.md",
            "extensions/python-fips-140-3-audit/scripts/scan_crypto.py",
            "extensions/python-release-pipeline/SKILL.md",
            "extensions/python-release-pipeline/references/trusted-publishing-and-hardening.md",
            "extensions/python-release-pipeline/references/versioning-and-templates.md",
            "native-extensions/port-to-meson-python/SKILL.md",
            "native-extensions/port-to-meson-python/reference/example.md",
            "native-extensions/port-to-meson-python/reference/meson-cookbook.md",
            "native-extensions/port-to-python-limited-api/SKILL.md",
            "native-extensions/port-to-python-limited-api/reference/api-substitutions.md",
            "native-extensions/port-to-python-limited-api/reference/background.md",
            "native-extensions/port-to-python-limited-api/reference/build-systems.md",
            "native-extensions/port-to-python-limited-api/reference/heap-types.md",
            "native-extensions/port-to-python-limited-api/reference/module-init.md",
            "native-extensions/port-to-python-limited-api/reference/refleak-detection.md",
            "native-extensions/port-to-scikit-build-core/SKILL.md",
            "native-extensions/port-to-scikit-build-core/reference/benefits.md",
            "native-extensions/port-to-scikit-build-core/reference/examples.md",
            "native-extensions/port-to-torch-stable-abi/SKILL.md",
            "native-extensions/port-to-torch-stable-abi/reference/background.md",
            "native-extensions/port-to-torch-stable-abi/reference/ports.md",
            "native-extensions/port-to-torch-stable-abi/reference/substitutions.md",
            "native-extensions/port-to-torch-stable-abi/reference/torch-compile.md",
            "native-extensions/port-to-torch-stable-abi/scripts/torch_target_version.py",
            "native-extensions/pybind11-to-nanobind/SKILL.md",
            "native-extensions/pybind11-to-nanobind/reference/api-map.md",
            "native-extensions/pybind11-to-nanobind/reference/example.md",
            "native-extensions/python-free-threaded-concurrency/SKILL.md",
            "native-extensions/python-free-threaded-concurrency/references/background.md",
            "native-extensions/python-free-threaded-concurrency/references/build-and-test.md",
            "native-extensions/python-free-threaded-concurrency/references/declaring-support.md",
            "native-extensions/python-free-threaded-concurrency/references/thread-safety.md",
            "skills/07-tooling-and-packaging/python-uv-and-packaging/references/build-backends-and-metadata.md",
        }
        spdx_decl_re = re.compile(r"^(?:#\s*|[_*])SPDX-License-Identifier:\s*Apache-2\.0\b", re.MULTILINE)
        apache_files: set[str] = set()
        for f in _iter_repo_files():
            rel = f.relative_to(REPO_ROOT).as_posix()
            if rel.startswith("tests/"):
                continue
            text = f.read_text(encoding="utf-8", errors="replace")
            if spdx_decl_re.search(text):
                apache_files.add(rel)
                self.assertIn("LICENSES/Apache-2.0.txt", text, f"Missing Apache-2.0 license link in {rel}")
                self.assertIn("NOTICE", text, f"Missing NOTICE link in {rel}")
                if rel.startswith("native-extensions/") and rel.endswith(".md"):
                    self.assertIn("LICENSE", text, f"Missing native-extensions/LICENSE link in {rel}")
        self.assertEqual(len(expected_apache), 41)
        self.assertEqual(
            apache_files,
            expected_apache,
            f"Apache-2.0 set mismatch: missing={sorted(expected_apache - apache_files)} "
            f"extra={sorted(apache_files - expected_apache)}",
        )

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

    def test_no_secret_leaking_shell_presence_idiom(self) -> None:
        # `${VAR:+SET}${VAR:-UNSET}` prints `SET<raw_secret>` whenever VAR is set.
        bad_idiom_re = re.compile(r"\$\{[A-Za-z0-9_]+:\+[^}]*\}\$\{[A-Za-z0-9_]+:-")
        offenders: list[str] = []
        for f in _iter_repo_files():
            rel = str(f.relative_to(REPO_ROOT))
            if rel.startswith("tests/"):
                continue
            text = f.read_text(encoding="utf-8", errors="replace")
            if bad_idiom_re.search(text):
                offenders.append(rel)
        self.assertEqual(offenders, [], f"Secret-leaking shell presence idiom found in: {offenders}")

    def test_no_dangling_crypto_skill_step_refs(self) -> None:
        crypto_dir = REPO_ROOT / "extensions/python-fips-140-3-audit"
        step_re = re.compile(r"SKILL(?:\.md)?\s+steps?\s+\d", re.IGNORECASE)
        offenders: list[str] = []
        for f in sorted(crypto_dir.rglob("*")):
            if f.is_file():
                text = f.read_text(encoding="utf-8", errors="replace")
                if step_re.search(text):
                    offenders.append(str(f.relative_to(REPO_ROOT)))
        self.assertEqual(offenders, [], f"Dangling SKILL step(s) refs found in: {offenders}")

    def test_phase4_native_extensions_and_crypto_consistency(self) -> None:
        # 1. Meson example & cookbook fixes.
        meson_ex = (REPO_ROOT / "native-extensions/port-to-meson-python/reference/example.md").read_text(encoding="utf-8")
        self.assertIn("find_program('python', 'python3'", meson_ex)
        self.assertNotIn("find_program('python3', 'python'", meson_ex)
        self.assertNotIn("Copied verbatim", meson_ex)

        meson_cb = (REPO_ROOT / "native-extensions/port-to-meson-python/reference/meson-cookbook.md").read_text(encoding="utf-8")
        meson_cb_body = meson_cb.split("---\n_SPDX", 1)[0]
        self.assertNotIn("exclude_files: ['*.pyc']", meson_cb_body)
        self.assertIn("exclude_directories: ['__pycache__']", meson_cb_body)
        self.assertNotIn("Copied verbatim", meson_cb)

        meson_sk = (REPO_ROOT / "native-extensions/port-to-meson-python/SKILL.md").read_text(encoding="utf-8")
        self.assertIn("[tool.cibuildwheel]", meson_sk)
        self.assertNotIn("[`secure-python-release-pipeline`]", meson_sk)

        # 2. scikit-build-core SKILL agrees with reference/examples.md.
        sk_skill = (REPO_ROOT / "native-extensions/port-to-scikit-build-core/SKILL.md").read_text(encoding="utf-8")
        self.assertIn("TORCH_INCLUDE_DIRS", sk_skill)
        self.assertIn("TORCH_TARGET_VERSION", sk_skill)
        self.assertNotIn("[`secure-python-release-pipeline`]", sk_skill)

        # 3. PyTorch stable ABI substitutions & handle safety.
        sub_md = (REPO_ROOT / "native-extensions/port-to-torch-stable-abi/reference/substitutions.md").read_text(encoding="utf-8")
        self.assertIn("`STD_CUDA_CHECK`, `STD_CUDA_KERNEL_LAUNCH_CHECK`", sub_md)
        self.assertNotIn("aoti_torch_get_current_cuda_stream(t.get_device_index(), (void**)&stream)", sub_md)
        self.assertIn("static_cast<cudaStream_t>(raw_stream)", sub_md)

        torch_sk = (REPO_ROOT / "native-extensions/port-to-torch-stable-abi/SKILL.md").read_text(encoding="utf-8")
        self.assertNotIn("from_blob(ptr, {1}, {1}, cpu, kLong", torch_sk)
        self.assertIn("torch::headeronly::ScalarType::Long", torch_sk)

        torch_bg = (REPO_ROOT / "native-extensions/port-to-torch-stable-abi/reference/background.md").read_text(encoding="utf-8")
        self.assertIn("0x030A0000", torch_bg)
        self.assertNotIn("Copied verbatim", torch_bg)

        # 4. nanobind split mode vs NB_STATIC separation.
        nb_sk = (REPO_ROOT / "native-extensions/pybind11-to-nanobind/SKILL.md").read_text(encoding="utf-8")
        self.assertIn("BACKEND_MODULE", nb_sk)
        self.assertIn("mutually exclusive", nb_sk)

        # 5. Limited API link label and Cython Meson recipe.
        lim_sk = (REPO_ROOT / "native-extensions/port-to-python-limited-api/SKILL.md").read_text(encoding="utf-8")
        self.assertNotIn("[`port-to-free-threaded-python`]", lim_sk)
        lim_bs = (REPO_ROOT / "native-extensions/port-to-python-limited-api/reference/build-systems.md").read_text(encoding="utf-8")
        self.assertNotIn("cython_gen.process", lim_bs.split("---\n_SPDX", 1)[0])

        # 6. Crypto refs: singular path fixed, OWASP 2025 A04, no <pinned> placeholder, CMVP #5586.
        pa = (REPO_ROOT / "extensions/python-fips-140-3-audit/references/python-audit.md").read_text(encoding="utf-8")
        self.assertNotIn("reference/weak-crypto.md", pa)
        self.assertIn("references/weak-crypto.md", pa)
        wc = (REPO_ROOT / "extensions/python-fips-140-3-audit/references/weak-crypto.md").read_text(encoding="utf-8")
        self.assertIn("owasp.org/Top10/2025/A04_2025-Cryptographic_Failures", wc)
        self.assertNotIn("Top10/2021/A02", wc)
        csk = (REPO_ROOT / "extensions/python-fips-140-3-audit/SKILL.md").read_text(encoding="utf-8")
        self.assertNotIn("ruff==<pinned>", csk)
        fip = (REPO_ROOT / "extensions/python-fips-140-3-audit/references/fips-140-3-and-openssl.md").read_text(encoding="utf-8")
        self.assertIn("#5586", fip)
        self.assertIn("#4985", fip)
        nc = (REPO_ROOT / "extensions/python-fips-140-3-audit/references/native-crypto.md").read_text(encoding="utf-8")
        self.assertNotIn("Copied verbatim", nc)

    def test_phase5_engineering_and_documentation_consistency(self) -> None:
        # 1. uv Dockerfile & uv_build pin.
        uv_docker = (REPO_ROOT / "skills/07-tooling-and-packaging/python-uv-and-packaging/references/uv-workspaces-and-docker.md").read_text(encoding="utf-8")
        self.assertIn("--no-editable", uv_docker)
        self.assertIn("COPY README.md LICENSE", uv_docker)
        self.assertNotIn("uv:0.9.0", uv_docker)

        # 2. OWASP LLM 2026 ordering & ToolRegistry + SEARCH_DOCS handling.
        llm_ref = (REPO_ROOT / "extensions/python-llm-and-mcp-security/references/owasp-llm-2026-python.md").read_text(encoding="utf-8")
        self.assertIn("LLM03:2026", llm_ref)
        self.assertIn("Hidden Context Exposure", llm_ref)
        self.assertNotIn("System Prompt Leakage", llm_ref)
        self.assertIn('extra") != "forbid"', llm_ref)
        self.assertIn("remaining_steps", llm_ref)
        llm_sk = (REPO_ROOT / "extensions/python-llm-and-mcp-security/SKILL.md").read_text(encoding="utf-8")
        self.assertIn("if tool is AllowedTool.SEARCH_DOCS:", llm_sk)

        # 3. Django 5.2 LTS / 6.x & get_user_model().
        dj_sk = (REPO_ROOT / "skills/02-architecture/django-expert/SKILL.md").read_text(encoding="utf-8")
        self.assertIn("5.2 LTS", dj_sk)
        self.assertIn("6.1", dj_sk)
        dj_ref = (REPO_ROOT / "skills/02-architecture/django-expert/references/models-serializers-testing.md").read_text(encoding="utf-8")
        self.assertIn("get_user_model()", dj_ref)
        self.assertNotIn("from django.contrib.auth.models import User", dj_ref)

        # 4. Async bounded shielded lease cleanup & OWASP citation.
        async_ref = (REPO_ROOT / "skills/03-async/python-async-concurrency/references/asyncio-patterns-311.md").read_text(encoding="utf-8")
        self.assertIn("asyncio.shield(cleanup)", async_ref)
        self.assertIn("asyncio.timeout", async_ref)
        async_sk = (REPO_ROOT / "skills/03-async/python-async-concurrency/SKILL.md").read_text(encoding="utf-8")
        self.assertNotIn("A10:2025", async_sk)
        self.assertIn("trust_env=False", async_sk)

        # 5. DB engineering PG18 gate & dialect-scoped connect_args.
        db_sk = (REPO_ROOT / "skills/06-performance-and-data/python-database-engineering/SKILL.md").read_text(encoding="utf-8")
        self.assertIn("PostgreSQL 18+", db_sk)
        db_ref = (REPO_ROOT / "skills/06-performance-and-data/python-database-engineering/references/sqlalchemy-alembic-psycopg.md").read_text(encoding="utf-8")
        self.assertIn("asyncpg", db_ref)
        self.assertIn("make_url", db_ref)

        # 6. Supply chain mktemp, --locked, Dependabot update-types, actions/attest.
        sc_sk = (REPO_ROOT / "skills/08-security/python-supply-chain-security/SKILL.md").read_text(encoding="utf-8")
        self.assertNotIn("/tmp/audit-req.txt", sc_sk)
        self.assertNotIn("/tmp/sbom-req.txt", sc_sk)
        self.assertIn("uv export --locked", sc_sk)
        sc_dep = (REPO_ROOT / "skills/08-security/python-supply-chain-security/references/dependabot-and-cooldowns.md").read_text(encoding="utf-8")
        self.assertEqual(sc_dep.count('update-types: ["minor", "patch"]'), 3)
        sc_scan = (REPO_ROOT / "skills/08-security/python-supply-chain-security/references/scanning-sbom-and-provenance.md").read_text(encoding="utf-8")
        self.assertNotIn("/tmp/sbom-req.txt", sc_scan)
        self.assertIn("uses: actions/attest@", sc_scan)

        # 7. Code review, API design, profiling, CI upload-artifact, release pipeline, fundamentals, debugging.
        cr_sk = (REPO_ROOT / "skills/04-testing/python-code-review/SKILL.md").read_text(encoding="utf-8")
        self.assertNotIn("automatically\n**`CRITICAL`**", cr_sk)
        api_sk = (REPO_ROOT / "skills/02-architecture/python-api-design/SKILL.md").read_text(encoding="utf-8")
        self.assertIn("Depends(require_auth)", api_sk)
        api_ver = (REPO_ROOT / "skills/02-architecture/python-api-design/references/versioning-and-breaking-changes.md").read_text(encoding="utf-8")
        self.assertNotIn("Unix timestamp or `@<epoch>`", api_ver)
        prof = (REPO_ROOT / "skills/06-performance-and-data/python-performance-engineering/references/profiling-cpu-memory.md").read_text(encoding="utf-8")
        self.assertIn("scalene run app_bench.py", prof)
        ci_tpl = (REPO_ROOT / "skills/07-tooling-and-packaging/python-ci-github-actions/references/ci-workflow-templates.md").read_text(encoding="utf-8")
        self.assertIn("actions/upload-artifact@", ci_tpl)
        self.assertIn("include-hidden-files: true", ci_tpl)
        rel_tpl = (REPO_ROOT / "extensions/python-release-pipeline/references/versioning-and-templates.md").read_text(encoding="utf-8")
        self.assertNotIn("\n          skip-existing: true\n", rel_tpl)
        self.assertIn("needs: [test]", rel_tpl)
        ps_sk = (REPO_ROOT / "skills/01-fundamentals/python-project-structure/SKILL.md").read_text(encoding="utf-8")
        self.assertIn('requires-python = ">=3.11"', ps_sk)
        dbg_ref = (REPO_ROOT / "skills/05-debugging-and-errors/python-debugging/references/python-debug-tools-and-hypotheses.md").read_text(encoding="utf-8")
        self.assertIn('hasattr(signal, "SIGUSR1")', dbg_ref)
        err_sk = (REPO_ROOT / "skills/05-debugging-and-errors/python-error-handling-and-resilience/SKILL.md").read_text(encoding="utf-8")
        self.assertIn("stop_after_delay", err_sk)

        # 8. Working-tree filesystem hygiene: zero world-writable files or directories.
        import stat
        ww = [
            str(p.relative_to(REPO_ROOT))
            for p in [REPO_ROOT, *REPO_ROOT.rglob("*")]
            if ".git" not in p.parts and (stat.S_IMODE(p.lstat().st_mode) & 0o002)
        ]
        self.assertEqual(ww, [], f"World-writable paths found: {ww}")

    def test_webdev_phase2_core_gaps_metadata_and_content(self) -> None:
        """Verify Phase 2 acceptance criteria (AC-2.1 through AC-2.5) content invariants."""
        # AC-2.1: fastapi-expert
        fa_sk = (REPO_ROOT / "skills/02-architecture/fastapi-expert/SKILL.md").read_text(encoding="utf-8")
        self.assertIn("Use when", fa_sk)
        self.assertIn("Not for Django", fa_sk)
        self.assertIn("lifespan", fa_sk)
        self.assertIn("BackgroundTasks", fa_sk)

        # AC-2.2: django-expert production expansion (no EOL Python 3.10)
        dj_sk = (REPO_ROOT / "skills/02-architecture/django-expert/SKILL.md").read_text(encoding="utf-8")
        dj_sk_flat = " ".join(dj_sk.split())
        self.assertIn("Use when", dj_sk_flat)
        self.assertIn("Not for FastAPI", dj_sk_flat)
        self.assertNotIn("3.10", dj_sk)
        self.assertIn("SessionAuthentication", dj_sk)
        dj_auth = (REPO_ROOT / "skills/02-architecture/django-expert/references/authentication.md").read_text(encoding="utf-8")
        self.assertIn("SessionAuthentication", dj_auth)
        self.assertIn("USERNAME_FIELD", dj_auth)
        dj_test = (REPO_ROOT / "skills/02-architecture/django-expert/references/models-serializers-testing.md").read_text(encoding="utf-8")
        self.assertIn("@pytest.mark.django_db", dj_test)
        self.assertIn("django_assert_num_queries", dj_test)
        dj_prod = (REPO_ROOT / "skills/02-architecture/django-expert/references/production-settings-and-migrations.md").read_text(encoding="utf-8")
        for token in (
            "transaction.on_commit",
            "AddIndexConcurrently",
            "SECURE_PROXY_SSL_HEADER",
            "CSRF_TRUSTED_ORIGINS",
            "check --deploy",
            "SECURE_CSP",
            "django.tasks",
            "ScopedRateThrottle",
        ):
            self.assertIn(token, dj_prod)

        # AC-2.3: python-web-cryptography clean-room MIT
        wc_sk = (REPO_ROOT / "skills/08-security/python-web-cryptography/SKILL.md").read_text(encoding="utf-8")
        self.assertIn("Use when", wc_sk)
        self.assertIn("Not for FIPS 140-3", wc_sk)
        self.assertNotIn("Apache-2.0", wc_sk)

        # AC-2.4: Auth lifecycle, uploads/XSS, API security, logging hooks
        auth_sk = (REPO_ROOT / "skills/08-security/python-auth-and-access-control/SKILL.md").read_text(encoding="utf-8")
        self.assertIn("Sessions vs. JWT Decision Matrix", auth_sk)
        auth_ref = (REPO_ROOT / "skills/08-security/python-auth-and-access-control/references/sessions-rbac-and-revalidation.md").read_text(encoding="utf-8")
        for token in ("__Host-session", "public_base_url", "k-anonymity", "DUMMY_ARGON2_HASH"):
            self.assertIn(token, auth_ref)
        log_audit = (REPO_ROOT / "skills/08-security/python-security-logging-and-errors/references/audit-events-and-redaction.md").read_text(encoding="utf-8")
        self.assertIn("ProcessorFormatter", log_audit)
        log_rfc = (REPO_ROOT / "skills/08-security/python-security-logging-and-errors/references/fail-closed-rfc9457.md").read_text(encoding="utf-8")
        self.assertIn("sensitive_variables", log_rfc)
        self.assertIn("EXCEPTION_HANDLER", log_rfc)

        # AC-2.5: DB engineering, async concurrency, API design, pytest, security testing
        db_sk = (REPO_ROOT / "skills/06-performance-and-data/python-database-engineering/SKILL.md").read_text(encoding="utf-8")
        self.assertIn("Use when", db_sk)
        self.assertIn("Order.id.desc()", db_sk)
        db_sa = (REPO_ROOT / "skills/06-performance-and-data/python-database-engineering/references/sqlalchemy-alembic-psycopg.md").read_text(encoding="utf-8")
        for token in ("create_async_engine", "expire_on_commit=False", "statement_cache_size", "lock_timeout", "naming_convention"):
            self.assertIn(token, db_sa)
        db_redis = (REPO_ROOT / "skills/06-performance-and-data/python-database-engineering/references/query-perf-and-redis.md").read_text(encoding="utf-8")
        self.assertNotIn(".setex(", db_redis)
        self.assertIn("socket_timeout", db_redis)
        db_dj = (REPO_ROOT / "skills/06-performance-and-data/python-database-engineering/references/django-orm-and-migrations.md").read_text(encoding="utf-8")
        self.assertIn("select_for_update(skip_locked=True)", db_dj)

        async_sk = (REPO_ROOT / "skills/03-async/python-async-concurrency/SKILL.md").read_text(encoding="utf-8")
        self.assertIn("sync_to_async", async_sk)
        async_ref = (REPO_ROOT / "skills/03-async/python-async-concurrency/references/asyncio-patterns-311.md").read_text(encoding="utf-8")
        self.assertIn("contextlib.suppress(asyncio.CancelledError)", async_ref)

        api_sk = (REPO_ROOT / "skills/02-architecture/python-api-design/SKILL.md").read_text(encoding="utf-8")
        self.assertIn("Annotated[", api_sk)
        api_ref = (REPO_ROOT / "skills/02-architecture/python-api-design/references/rest-openapi-and-rfc9457.md").read_text(encoding="utf-8")
        self.assertIn("exclude_unset=True", api_ref)
        self.assertIn("docs_url=None", api_ref)

        pyt_web = (REPO_ROOT / "skills/04-testing/python-pytest-and-tdd/references/web-api-and-db-testing.md").read_text(encoding="utf-8")
        self.assertIn("ASGITransport", pyt_web)
        self.assertIn("create_savepoint", pyt_web)
        self.assertIn("dependency_overrides.clear()", pyt_web)

        sec_sast = (REPO_ROOT / "skills/08-security/python-security-testing-and-review/references/sast-and-pr-security-review.md").read_text(encoding="utf-8")
        self.assertIn("uvx --from", sec_sast)
        self.assertIn("asyncio.Barrier", sec_sast)
        sec_dast = (REPO_ROOT / "skills/08-security/python-security-testing-and-review/references/dast-fuzzing-and-poc-triage.md").read_text(encoding="utf-8")
        self.assertIn("schemathesis.openapi.from_asgi", sec_dast)

    def test_webdev_phase3_deployment_and_tooling_content(self) -> None:
        """Verify Phase 3 acceptance criteria (AC-3.1 and AC-3.2) content invariants."""
        # AC-3.1: python-web-deployment
        dep_sk = (REPO_ROOT / "skills/07-tooling-and-packaging/python-web-deployment/SKILL.md").read_text(encoding="utf-8")
        dep_low = " ".join(dep_sk.split()).lower()
        for kw in ("dockerfile", "uvicorn", "gunicorn", "nginx", "asgi", "wsgi", "use when"):
            self.assertIn(kw, dep_low)
        self.assertIn("uvicorn_worker.UvicornWorker", dep_sk)
        dep_docker = (REPO_ROOT / "skills/07-tooling-and-packaging/python-web-deployment/references/docker-servers-and-nginx.md").read_text(encoding="utf-8")
        for token in (".dockerignore", "--no-editable", "HEALTHCHECK", "proxy_pass", "X-Forwarded-Proto", "Granian", "USER appuser"):
            self.assertIn(token, dep_docker)
        dep_ops = (REPO_ROOT / "skills/07-tooling-and-packaging/python-web-deployment/references/migrations-backups-and-cd.md").read_text(encoding="utf-8")
        for token in ("/healthz", "/readyz", "WhiteNoise", "pg_dump", "PITR", "actions/attest@"):
            self.assertIn(token, dep_ops)

        # AC-3.2: Rebalanced tooling, CI, lint, typing, supply chain, review, debugging, perf, best practices, bash
        uv_sk = (REPO_ROOT / "skills/07-tooling-and-packaging/python-uv-and-packaging/SKILL.md").read_text(encoding="utf-8")
        self.assertIn("package = false", uv_sk)
        uv_bb = (REPO_ROOT / "skills/07-tooling-and-packaging/python-uv-and-packaging/references/build-backends-and-metadata.md").read_text(encoding="utf-8")
        self.assertIn("uv_build>=0.13,<0.14", uv_bb)
        self.assertNotIn("uv_build>=0.9", uv_bb)
        self.assertIn("SPDX-License-Identifier: Apache-2.0", uv_bb)

        ci_sk = (REPO_ROOT / "skills/07-tooling-and-packaging/python-ci-github-actions/SKILL.md").read_text(encoding="utf-8")
        for token in ("services:", "concurrency:", "timeout-minutes: 15", "enable-cache: true", "mypy ."):
            self.assertIn(token, ci_sk)

        lint_ref = (REPO_ROOT / "skills/07-tooling-and-packaging/python-lint-and-precommit/references/ruff-rules-and-migration.md").read_text(encoding="utf-8")
        for token in ('"DJ"', '"FAST"', '"ASYNC"', '"DTZ"', "**/migrations/**"):
            self.assertIn(token, lint_ref)
        pc_ref = (REPO_ROOT / "skills/07-tooling-and-packaging/python-lint-and-precommit/references/precommit-recipes-and-ci.md").read_text(encoding="utf-8")
        self.assertIn("uv run mypy .", pc_ref)

        ts_sk = (REPO_ROOT / "skills/01-fundamentals/python-type-safety/SKILL.md").read_text(encoding="utf-8")
        self.assertIn("uv run stubtest", ts_sk)
        self.assertNotIn("mypy.stubtest", ts_sk)
        self.assertIn("django-stubs", ts_sk)

        sc_scan = (REPO_ROOT / "skills/08-security/python-supply-chain-security/references/scanning-sbom-and-provenance.md").read_text(encoding="utf-8")
        self.assertIn("trivy-action@", sc_scan)
        self.assertIn("pull_request:", sc_scan)

        cr_sk = (REPO_ROOT / "skills/04-testing/python-code-review/SKILL.md").read_text(encoding="utf-8")
        self.assertNotIn("(Policy B)", cr_sk)
        self.assertIn("BackgroundTasks", cr_sk)

        dbg_sk = (REPO_ROOT / "skills/05-debugging-and-errors/python-debugging/SKILL.md").read_text(encoding="utf-8")
        self.assertNotIn("(SEC-13 Remediation)", dbg_sk)
        self.assertIn("MissingGreenlet", dbg_sk)

        bp_sk = (REPO_ROOT / "skills/01-fundamentals/python-best-practices/SKILL.md").read_text(encoding="utf-8")
        self.assertIn("-> Self:", bp_sk)
        self.assertNotIn('-> "InvoiceSnapshot":', bp_sk)
        self.assertIn("decimal.Decimal", bp_sk)

        bash_sk = (REPO_ROOT / "extensions/bash-defensive-patterns/SKILL.md").read_text(encoding="utf-8")
        self.assertIn('exec "$@"', bash_sk)
        self.assertIn('find "./${input_dir#./}"', bash_sk)

    def test_webdev_phase4_proportionality_and_deduplication_content(self) -> None:
        """Verify Phase 4 acceptance criteria (AC-4.1 through AC-4.3) content invariants."""
        # AC-4.1: Architecture 3-tier ladder & DB security proportionality
        arch_sk = (REPO_ROOT / "skills/02-architecture/python-architecture-and-design/SKILL.md").read_text(encoding="utf-8")
        for token in ("3-Tier Complexity Ladder", "Tier 1", "Tier 2", "Tier 3", "pydantic[email]", "Choosing Django vs. FastAPI"):
            self.assertIn(token, arch_sk)
        db_sec_sk = (REPO_ROOT / "skills/08-security/python-database-security/SKILL.md").read_text(encoding="utf-8")
        self.assertIn("ColumnElement[Any]", db_sec_sk)
        self.assertIn("Single-tenant / B2C", db_sec_sk)
        db_sec_rls = (REPO_ROOT / "skills/08-security/python-database-security/references/postgresql-rls-and-least-privilege.md").read_text(encoding="utf-8")
        self.assertIn("JSONSerializer", db_sec_rls)
        self.assertIn("AsyncSession", db_sec_rls)
        db_sec_sqli = (REPO_ROOT / "skills/08-security/python-database-security/references/sqli-and-dynamic-identifiers.md").read_text(encoding="utf-8")
        self.assertIn(".filter(**untrusted_dict)", db_sec_sqli)

        # AC-4.2: Proportionality across observability, error handling, test infra, secrets, background jobs, guardrails
        obs_sk = (REPO_ROOT / "skills/05-debugging-and-errors/python-observability/SKILL.md").read_text(encoding="utf-8")
        for token in ("3-Tier Observability Adoption Ladder", "PROMETHEUS_MULTIPROC_DIR", "/healthz", "/readyz", "send_default_pii=False"):
            self.assertIn(token, obs_sk)
        err_sk = (REPO_ROOT / "skills/05-debugging-and-errors/python-error-handling-and-resilience/SKILL.md").read_text(encoding="utf-8")
        self.assertNotIn("(TC-08 Remediation)", err_sk)
        self.assertIn("DomainValidationError", err_sk)
        self.assertIn("SIGTERM", err_sk)
        err_ret = (REPO_ROOT / "skills/05-debugging-and-errors/python-error-handling-and-resilience/references/retries-and-stability-patterns.md").read_text(encoding="utf-8")
        self.assertIn("httpx.AsyncClient", err_ret)
        ti_sk = (REPO_ROOT / "skills/04-testing/python-test-infrastructure/SKILL.md").read_text(encoding="utf-8")
        for token in ("pytest-asyncio", "pytest-django", "**/migrations/*", "Optional Specialized Verification"):
            self.assertIn(token, ti_sk)
        ti_ref = (REPO_ROOT / "skills/04-testing/python-test-infrastructure/references/pytest-and-coverage-config.md").read_text(encoding="utf-8")
        self.assertIn("coverage >= 7.10", ti_ref)
        sec_cfg_sk = (REPO_ROOT / "skills/08-security/python-secrets-and-config-security/SKILL.md").read_text(encoding="utf-8")
        self.assertIn("Deployment-Tier Secrets Matrix", sec_cfg_sk)
        self.assertIn("uv run --env-file .env", sec_cfg_sk)
        sec_cfg_ref = (REPO_ROOT / "skills/08-security/python-secrets-and-config-security/references/pydantic-settings-and-secretstr.md").read_text(encoding="utf-8")
        self.assertIn("SECRET_KEY_FALLBACKS", sec_cfg_ref)
        bg_sk = (REPO_ROOT / "skills/03-async/python-background-jobs/SKILL.md").read_text(encoding="utf-8")
        for token in ("3-Tier Durability Ladder", "django.tasks", "lease_until < :now"):
            self.assertIn(token, bg_sk)
        bg_ref = (REPO_ROOT / "skills/03-async/python-background-jobs/references/celery-dramatiq-arq.md").read_text(encoding="utf-8")
        self.assertIn("task_ignore_result=True", bg_ref)
        ag_sk = (REPO_ROOT / "skills/07-tooling-and-packaging/python-agent-guardrails/SKILL.md").read_text(encoding="utf-8")
        self.assertIn("Universal Repo Guardrails vs. Optional Claude Code Hook Wiring", ag_sk)
        ag_ref = (REPO_ROOT / "skills/07-tooling-and-packaging/python-agent-guardrails/references/hook-contracts-and-admission.md").read_text(encoding="utf-8")
        self.assertIn("uv run mypy .", ag_ref)
        self.assertNotIn("mypy src tests", ag_ref)

    def test_webdev_phase5_relocations_and_inbound_links(self) -> None:
        """Verify Phase 5 relocations (AC-5.1), zero unintended orphans, and extension polish (AC-5.2)."""
        expected_present = [
            "skills/02-architecture/django-expert/SKILL.md",
            "native-extensions/python-free-threaded-concurrency/SKILL.md",
            "extensions/python-release-pipeline/SKILL.md",
            "extensions/python-fips-140-3-audit/SKILL.md",
            "extensions/python-llm-and-mcp-security/SKILL.md",
        ]
        expected_absent = [
            "extensions/django-expert",
            "skills/03-async/python-free-threaded-concurrency",
            "skills/07-tooling-and-packaging/python-release-pipeline",
            "skills/08-security/python-crypto-and-fips-audit",
            "skills/08-security/python-llm-and-mcp-security",
        ]
        for rel in expected_present:
            self.assertTrue((REPO_ROOT / rel).is_file(), f"Missing relocated skill: {rel}")
        for rel in expected_absent:
            self.assertFalse((REPO_ROOT / rel).exists(), f"Old skill path still exists: {rel}")

        # AC-5.2: Verify required inbound links from Core skills (no unintended orphans).
        core_md_files = [
            p for p in _iter_markdown_files()
            if p.relative_to(REPO_ROOT).parts[0] == "skills"
        ]
        inbound_targets: dict[Path, list[Path]] = {}
        for md in core_md_files:
            text = re.sub(r"```.*?```", "", md.read_text(encoding="utf-8"), flags=re.DOTALL)
            for match in LINK_RE.finditer(text):
                raw_target = match.group(1).strip()
                if raw_target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                target_path = raw_target.split("#", 1)[0]
                if not target_path:
                    continue
                resolved = (md.parent / target_path).resolve()
                if resolved != md.resolve():
                    inbound_targets.setdefault(resolved, []).append(md)

        for target_rel in (
            "skills/01-fundamentals/python-best-practices/SKILL.md",
            "skills/01-fundamentals/python-project-structure/SKILL.md",
            "skills/02-architecture/django-expert/SKILL.md",
            "skills/02-architecture/fastapi-expert/SKILL.md",
            "skills/05-debugging-and-errors/python-debugging/SKILL.md",
            "extensions/bash-defensive-patterns/SKILL.md",
            "native-extensions/port-to-meson-python/SKILL.md",
        ):
            target = (REPO_ROOT / target_rel).resolve()
            self.assertTrue(
                inbound_targets.get(target),
                f"Expected >= 1 inbound link from Core skills/ to {target_rel}",
            )

        # Task 5.2 polish checks (WD-32, WD-34).
        ft_sk = (REPO_ROOT / "native-extensions/python-free-threaded-concurrency/SKILL.md").read_text(encoding="utf-8")
        self.assertIn("Use when", ft_sk)
        self.assertIn("cp314t", ft_sk)
        ft_ts = (REPO_ROOT / "native-extensions/python-free-threaded-concurrency/references/thread-safety.md").read_text(encoding="utf-8")
        self.assertIn("functools.lru_cache", ft_ts)

        fips_sk = (REPO_ROOT / "extensions/python-fips-140-3-audit/SKILL.md").read_text(encoding="utf-8")
        self.assertIn("name: python-fips-140-3-audit", fips_sk)
        self.assertLess(fips_sk.index("uv run scripts/scan_crypto.py"), fips_sk.index("python3 scripts/scan_crypto.py"))
        fips_ts = (REPO_ROOT / "extensions/python-fips-140-3-audit/references/trust-store.md").read_text(encoding="utf-8")
        self.assertIn("Scope & Provenance", fips_ts)
        self.assertNotIn("Audit the artifact you", fips_ts)

        llm_ref = (REPO_ROOT / "extensions/python-llm-and-mcp-security/references/owasp-llm-2026-python.md").read_text(encoding="utf-8")
        self.assertIn("is_disconnected()", llm_ref)
        self.assertIn("img-src", llm_ref)
        mcp_ref = (REPO_ROOT / "extensions/python-llm-and-mcp-security/references/owasp-mcp-beta-assessment.md").read_text(encoding="utf-8")
        self.assertIn("Streamable HTTP", mcp_ref)
        self.assertIn("Origin", mcp_ref)

        temp_sk = (REPO_ROOT / "extensions/temporal-python-testing/SKILL.md").read_text(encoding="utf-8")
        self.assertIn("activity_executor", temp_sk)
        self.assertIn("test_server_existing_path", temp_sk)

        mtls_sk = (REPO_ROOT / "extensions/python-mtls-security/SKILL.md").read_text(encoding="utf-8")
        self.assertIn("Use when", mtls_sk)
        self.assertIn("trust_env=False", mtls_sk)
        self.assertIn("httpx.AsyncClient", mtls_sk)
        mtls_ref = (REPO_ROOT / "extensions/python-mtls-security/references/mtls-rotation-and-mesh.md").read_text(encoding="utf-8")
        self.assertIn("dict[str, Any]", mtls_ref)

        cli_sk = (REPO_ROOT / "extensions/python-cli-developer/SKILL.md").read_text(encoding="utf-8")
        self.assertIn("Annotated[OutputFormat, typer.Option", cli_sk)

    def test_webdev_phase6_readme_sources_notice_and_symlink_sync(self) -> None:
        """Verify Phase 6 catalog, provenance, licensing counts, and Core symlink install sync."""
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        sources = (REPO_ROOT / "SOURCES.md").read_text(encoding="utf-8")
        notice = (REPO_ROOT / "NOTICE").read_text(encoding="utf-8")
        contributing = (REPO_ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
        smoke = (REPO_ROOT / "docs/AGENT_SMOKE_TESTS.md").read_text(encoding="utf-8")

        # 1. Exact README catalog-to-filesystem 44-skill parity and section placement.
        on_disk_skills = {
            p.relative_to(REPO_ROOT).as_posix()
            for p in _iter_markdown_files()
            if p.name == "SKILL.md"
        }
        catalog_start = readme.index("## Complete 44-Skill Catalog")
        catalog_end = readme.index("## Supported AI Coding Agents & Installation")
        catalog = readme[catalog_start:catalog_end]
        readme_skills = {
            m.group(1).strip()
            for m in LINK_RE.finditer(catalog)
            if m.group(1).strip().endswith("/SKILL.md")
        }
        self.assertEqual(
            readme_skills,
            on_disk_skills,
            f"README catalog mismatch: missing={sorted(on_disk_skills - readme_skills)} "
            f"extra={sorted(readme_skills - on_disk_skills)}",
        )

        # Verify each track section only lists skills belonging to that track.
        core_sec = catalog[catalog.index("### Core Skills"):catalog.index("### Optional & Supporting Extensions")]
        ext_sec = catalog[catalog.index("### Optional & Supporting Extensions"):catalog.index("### Native Extensions Track")]
        native_sec = catalog[catalog.index("### Native Extensions Track"):]
        core_links = {m.group(1).strip() for m in LINK_RE.finditer(core_sec) if m.group(1).endswith("/SKILL.md")}
        ext_links = {m.group(1).strip() for m in LINK_RE.finditer(ext_sec) if m.group(1).endswith("/SKILL.md")}
        native_links = {m.group(1).strip() for m in LINK_RE.finditer(native_sec) if m.group(1).endswith("/SKILL.md")}
        self.assertEqual(len(core_links), 31)
        self.assertTrue(all(p.startswith("skills/") for p in core_links))
        self.assertEqual(len(ext_links), 7)
        self.assertTrue(all(p.startswith("extensions/") for p in ext_links))
        self.assertEqual(len(native_links), 6)
        self.assertTrue(all(p.startswith("native-extensions/") for p in native_links))

        # 2. SOURCES.md documents every skill directory (44) and every helper script (11).
        for smd_rel in sorted(on_disk_skills):
            skill_dir = str(Path(smd_rel).parent.as_posix())
            self.assertIn(f"`{skill_dir}`", sources, f"SOURCES.md missing skill entry: {skill_dir}")
        script_files = [
            p.relative_to(REPO_ROOT).as_posix()
            for p in _iter_repo_files()
            if p.suffix == ".py" and "scripts" in p.relative_to(REPO_ROOT).parts
        ]
        self.assertEqual(len(script_files), 11)
        for sp in script_files:
            self.assertIn(f"`{sp}`", sources, f"SOURCES.md missing helper script entry: {sp}")

        # 3. Exact file-count & Apache-2.0 count parity across README, SOURCES, NOTICE, and disk.
        total_files = len(_iter_repo_files())
        self.assertIn(f"`{total_files}` Files Total", readme)
        self.assertIn(f"**{total_files} repository files total**", sources)
        self.assertIn(f"Across the {total_files} files on disk", notice)
        self.assertIn("44-skill", contributing)
        self.assertIn("fastapi-expert", smoke)
        self.assertIn("python-web-deployment", smoke)
        self.assertIn("python-web-cryptography", smoke)
        self.assertIn("django-expert", smoke)

        # Ensure internal audit/remediation jargon does not leak into public root docs.
        internal_jargon_re = re.compile(
            r"\b(?:D-0[1-9]|SEC-\d{2}|TC-\d{2}|F-0[1-9]|Tier\s+(?:I|II|III)|Phases?\s+1[–-]4)\b"
        )
        for doc_name, content in (
            ("README.md", readme),
            ("SOURCES.md", sources),
            ("NOTICE", notice),
            ("CONTRIBUTING.md", contributing),
            ("docs/AGENT_SMOKE_TESTS.md", smoke),
        ):
            hits = internal_jargon_re.findall(content)
            self.assertEqual(hits, [], f"Internal audit jargon leaked into {doc_name}: {hits}")

        # 4. Symlink installation of all 31 Core skills resolves GUARDRAILS.md cleanly.
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / ".agents" / "skills"
            dest.mkdir(parents=True)
            for skill_dir in sorted(REPO_ROOT.glob("skills/*/*")):
                if skill_dir.is_dir():
                    (dest / skill_dir.name).symlink_to(skill_dir)
            installed_names = {p.name for p in dest.iterdir() if p.is_symlink()}
            self.assertEqual(len(installed_names), 31)
            for must_have in ("django-expert", "fastapi-expert", "python-web-deployment", "python-web-cryptography"):
                self.assertIn(must_have, installed_names)
            for link in dest.iterdir():
                real_guardrails = (link.resolve() / "../../../GUARDRAILS.md").resolve()
                self.assertTrue(real_guardrails.is_file(), f"GUARDRAILS.md unresolved via {link.name}")


if __name__ == "__main__":
    unittest.main()
