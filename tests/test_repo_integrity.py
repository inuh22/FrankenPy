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
        crypto_dir = REPO_ROOT / "skills/08-security/python-crypto-and-fips-audit"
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
        pa = (REPO_ROOT / "skills/08-security/python-crypto-and-fips-audit/references/python-audit.md").read_text(encoding="utf-8")
        self.assertNotIn("reference/weak-crypto.md", pa)
        self.assertIn("references/weak-crypto.md", pa)
        wc = (REPO_ROOT / "skills/08-security/python-crypto-and-fips-audit/references/weak-crypto.md").read_text(encoding="utf-8")
        self.assertIn("owasp.org/Top10/2025/A04_2025-Cryptographic_Failures", wc)
        self.assertNotIn("Top10/2021/A02", wc)
        csk = (REPO_ROOT / "skills/08-security/python-crypto-and-fips-audit/SKILL.md").read_text(encoding="utf-8")
        self.assertNotIn("ruff==<pinned>", csk)
        fip = (REPO_ROOT / "skills/08-security/python-crypto-and-fips-audit/references/fips-140-3-and-openssl.md").read_text(encoding="utf-8")
        self.assertIn("#5586", fip)
        self.assertIn("#4985", fip)
        nc = (REPO_ROOT / "skills/08-security/python-crypto-and-fips-audit/references/native-crypto.md").read_text(encoding="utf-8")
        self.assertNotIn("Copied verbatim", nc)

    def test_phase5_engineering_and_documentation_consistency(self) -> None:
        # 1. uv Dockerfile & uv_build pin.
        uv_docker = (REPO_ROOT / "skills/07-tooling-and-packaging/python-uv-and-packaging/references/uv-workspaces-and-docker.md").read_text(encoding="utf-8")
        self.assertIn("--no-editable", uv_docker)
        self.assertIn("COPY README.md LICENSE", uv_docker)
        self.assertNotIn("uv:0.9.0", uv_docker)

        # 2. OWASP LLM 2026 ordering & ToolRegistry + SEARCH_DOCS handling.
        llm_ref = (REPO_ROOT / "skills/08-security/python-llm-and-mcp-security/references/owasp-llm-2026-python.md").read_text(encoding="utf-8")
        self.assertIn("LLM03:2026", llm_ref)
        self.assertIn("Hidden Context Exposure", llm_ref)
        self.assertNotIn("System Prompt Leakage", llm_ref)
        self.assertIn('extra") != "forbid"', llm_ref)
        self.assertIn("remaining_steps", llm_ref)
        llm_sk = (REPO_ROOT / "skills/08-security/python-llm-and-mcp-security/SKILL.md").read_text(encoding="utf-8")
        self.assertIn("if tool is AllowedTool.SEARCH_DOCS:", llm_sk)

        # 3. Django 5.2 LTS / 6.x & get_user_model().
        dj_sk = (REPO_ROOT / "extensions/django-expert/SKILL.md").read_text(encoding="utf-8")
        self.assertIn("5.2 LTS", dj_sk)
        self.assertIn("6.1", dj_sk)
        dj_ref = (REPO_ROOT / "extensions/django-expert/references/models-serializers-testing.md").read_text(encoding="utf-8")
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
        self.assertEqual(sc_dep.count('update-types: ["minor", "patch"]'), 2)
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
        rel_tpl = (REPO_ROOT / "skills/07-tooling-and-packaging/python-release-pipeline/references/versioning-and-templates.md").read_text(encoding="utf-8")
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


if __name__ == "__main__":
    unittest.main()
