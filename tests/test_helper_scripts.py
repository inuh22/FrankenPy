# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Juni (inuh22)
"""Read-only verification tests for all 11 FrankenPy helper scripts."""

from __future__ import annotations

import ast
import hashlib
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

SCRIPTS = {
    "torch_target_version": REPO_ROOT / "native-extensions/port-to-torch-stable-abi/scripts/torch_target_version.py",
    "check_py_typed": REPO_ROOT / "skills/01-fundamentals/python-type-safety/scripts/check_py_typed.py",
    "check_test_config": REPO_ROOT / "skills/04-testing/python-test-infrastructure/scripts/check_test_config.py",
    "check_guardrails": REPO_ROOT / "skills/07-tooling-and-packaging/python-agent-guardrails/scripts/check_guardrails.py",
    "check_workflows": REPO_ROOT / "skills/07-tooling-and-packaging/python-ci-github-actions/scripts/check_workflows.py",
    "check_precommit_config": REPO_ROOT / "skills/07-tooling-and-packaging/python-lint-and-precommit/scripts/check_precommit_config.py",
    "check_ruff_config": REPO_ROOT / "skills/07-tooling-and-packaging/python-lint-and-precommit/scripts/check_ruff_config.py",
    "check_release_setup": REPO_ROOT / "extensions/python-release-pipeline/scripts/check_release_setup.py",
    "check_wheel": REPO_ROOT / "skills/07-tooling-and-packaging/python-uv-and-packaging/scripts/check_wheel.py",
    "scan_crypto": REPO_ROOT / "extensions/python-fips-140-3-audit/scripts/scan_crypto.py",
    "check_supply_chain": REPO_ROOT / "skills/08-security/python-supply-chain-security/scripts/check_supply_chain.py",
}


def _run_script(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.run(
        [sys.executable, "-B", str(script), *args],
        capture_output=True,
        text=True,
        timeout=15,
        env=env,
        check=False,
    )


def _tree_digest(root: Path) -> dict[str, str]:
    snapshot: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        rel = str(p.relative_to(root))
        if p.is_file():
            snapshot[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
        elif p.is_dir():
            snapshot[rel + "/"] = "DIR"
    return snapshot


class TestHelperScriptsStaticAndCLI(unittest.TestCase):
    """Static AST, safety, and --help checks for all 11 helper scripts."""

    def test_all_scripts_parse_311_and_have_no_unsafe_constructs(self) -> None:
        for name, path in SCRIPTS.items():
            with self.subTest(script=name):
                code = path.read_text(encoding="utf-8")
                tree = ast.parse(code)
                ast.parse(code, feature_version=(3, 11))
                for node in ast.walk(tree):
                    if isinstance(node, ast.ExceptHandler):
                        self.assertIsNotNone(node.type, f"Bare except in {name}")
                    if isinstance(node, ast.keyword) and node.arg == "shell":
                        if isinstance(node.value, ast.Constant):
                            self.assertNotEqual(node.value.value, True, f"shell=True in {name}")

    def test_all_scripts_help_exit_zero(self) -> None:
        for name, path in SCRIPTS.items():
            with self.subTest(script=name):
                res = _run_script(path, "--help")
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertIn("usage:", res.stdout.lower())


class TestHelperScriptsIsolatedReadOnly(unittest.TestCase):
    """Execute bundled scripts against temporary fixtures and verify read-only behavior."""

    def test_torch_target_version_roundtrip(self) -> None:
        enc = _run_script(SCRIPTS["torch_target_version"], "encode", "2.10")
        self.assertEqual(enc.returncode, 0, enc.stderr)
        token = enc.stdout.strip().splitlines()[-1].strip()
        dec = _run_script(SCRIPTS["torch_target_version"], "decode", token)
        self.assertEqual(dec.returncode, 0, dec.stderr)
        self.assertIn("2.10", dec.stdout)

    def test_check_workflows_passes_frankenpy_own_ci_and_catches_unpinned(self) -> None:
        own = _run_script(
            SCRIPTS["check_workflows"],
            "--repo",
            str(REPO_ROOT),
            "--require-merge-group",
            "--strict",
        )
        self.assertEqual(own.returncode, 0, f"stdout:\n{own.stdout}\nstderr:\n{own.stderr}")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf = root / ".github/workflows/bad.yml"
            wf.parent.mkdir(parents=True)
            wf.write_text(
                "name: bad\non: [push]\njobs:\n  t:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - uses: actions/checkout@v4\n",
                encoding="utf-8",
            )
            before = _tree_digest(root)
            bad = _run_script(SCRIPTS["check_workflows"], "--repo", str(root), "--strict")
            self.assertEqual(bad.returncode, 1)
            self.assertIn("E001", bad.stderr)
            self.assertEqual(_tree_digest(root), before)

    def test_check_py_typed_pass_and_fail_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pkg = root / "src/demo"
            pkg.mkdir(parents=True)
            (pkg / "__init__.py").write_text("", encoding="utf-8")
            (root / "pyproject.toml").write_text('[project]\nname = "demo"\n', encoding="utf-8")
            before = _tree_digest(root)
            fail = _run_script(SCRIPTS["check_py_typed"], "--root", str(root), "--package", "demo", "--source-only")
            self.assertNotEqual(fail.returncode, 0)
            self.assertEqual(_tree_digest(root), before)

            (pkg / "py.typed").write_text("", encoding="utf-8")
            before2 = _tree_digest(root)
            ok = _run_script(SCRIPTS["check_py_typed"], "--root", str(root), "--package", "demo", "--source-only")
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
            self.assertEqual(_tree_digest(root), before2)

    def test_check_test_config_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pyproject.toml").write_text(
                '[tool.pytest.ini_options]\ntestpaths = ["tests"]\n'
                '[tool.coverage.run]\nbranch = true\nsource = ["src"]\n'
                '[tool.coverage.report]\nfail_under = 80\n',
                encoding="utf-8",
            )
            before = _tree_digest(root)
            res = _run_script(SCRIPTS["check_test_config"], "--root", str(root))
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertEqual(_tree_digest(root), before)

    def test_check_ruff_config_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pyproject.toml").write_text(
                '[tool.ruff]\ntarget-version = "py311"\nline-length = 100\n'
                '[tool.ruff.lint]\nselect = ["E4", "E7", "E9", "F", "I", "B", "UP", "S"]\n',
                encoding="utf-8",
            )
            before = _tree_digest(root)
            res = _run_script(SCRIPTS["check_ruff_config"], "--root", str(root), "--strict")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertEqual(_tree_digest(root), before)

    def test_check_precommit_config_pass_and_fail_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / ".pre-commit-config.yaml"
            cfg.write_text(
                "repos:\n"
                "  - repo: https://github.com/astral-sh/ruff-pre-commit\n"
                "    rev: v0.11.0\n"
                "    hooks:\n"
                "      - id: ruff\n",
                encoding="utf-8",
            )
            before = _tree_digest(root)
            ok = _run_script(SCRIPTS["check_precommit_config"], str(cfg))
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
            self.assertEqual(_tree_digest(root), before)

            cfg.write_text(
                "repos:\n"
                "  - repo: https://github.com/astral-sh/ruff-pre-commit\n"
                "    rev: main\n"
                "    hooks:\n"
                "      - id: ruff\n",
                encoding="utf-8",
            )
            bad = _run_script(SCRIPTS["check_precommit_config"], str(cfg), "--strict")
            self.assertEqual(bad.returncode, 1)

    def test_check_wheel_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dist = root / "dist"
            dist.mkdir()
            pkg = root / "src/demo"
            pkg.mkdir(parents=True)
            (pkg / "__init__.py").write_text("", encoding="utf-8")
            (pkg / "py.typed").write_text("", encoding="utf-8")

            whl = dist / "demo-0.1.0-py3-none-any.whl"
            with zipfile.ZipFile(whl, "w") as zf:
                zf.writestr("demo/__init__.py", "")
                zf.writestr("demo/py.typed", "")
                zf.writestr("demo-0.1.0.dist-info/METADATA", "Name: demo\nVersion: 0.1.0\n")
                zf.writestr("demo-0.1.0.dist-info/WHEEL", "Wheel-Version: 1.0\n")
                zf.writestr("demo-0.1.0.dist-info/RECORD", "")

            sdist = dist / "demo-0.1.0.tar.gz"
            with tarfile.open(sdist, "w:gz") as tf:
                for member_name in ("demo-0.1.0/pyproject.toml", "demo-0.1.0/src/demo/__init__.py"):
                    info = tarfile.TarInfo(member_name)
                    info.size = 0
                    tf.addfile(info)

            before = _tree_digest(root)
            res = _run_script(SCRIPTS["check_wheel"], "--project-root", str(root), str(dist))
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertEqual(_tree_digest(root), before)

    def test_check_guardrails_release_and_supply_chain_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "SECURITY.md").write_text("# Security\n", encoding="utf-8")
            (root / "pyproject.toml").write_text('[project]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8")
            before = _tree_digest(root)

            sc = _run_script(SCRIPTS["check_supply_chain"], "--root", str(root))
            self.assertIn("PASS security-policy: SECURITY.md present", sc.stdout)
            self.assertEqual(_tree_digest(root), before)

            gr = _run_script(SCRIPTS["check_guardrails"], "--root", str(root))
            self.assertIn(gr.returncode, (0, 1))
            self.assertEqual(_tree_digest(root), before)

            rel = _run_script(SCRIPTS["check_release_setup"], "--repo", str(root))
            self.assertIn(rel.returncode, (0, 1))
            self.assertEqual(_tree_digest(root), before)

    def test_scan_crypto_rejects_non_binary_and_directory_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            txt = root / "notes.txt"
            txt.write_text("plain text\n", encoding="utf-8")
            before = _tree_digest(root)
            res_txt = _run_script(SCRIPTS["scan_crypto"], str(txt))
            self.assertNotEqual(res_txt.returncode, 0)
            res_dir = _run_script(SCRIPTS["scan_crypto"], str(root))
            self.assertNotEqual(res_dir.returncode, 0)
            self.assertEqual(_tree_digest(root), before)

    def test_security_helper_scripts_block_adversarial_bypasses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1. check_workflows.py catches inline pull_request_target + permissions: write-all
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "bad.yml").write_text(
                "name: bad\non: pull_request_target\npermissions: write-all\n"
                "jobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
                encoding="utf-8",
            )
            wf_res = _run_script(SCRIPTS["check_workflows"], "--repo", str(root))
            self.assertEqual(wf_res.returncode, 1)
            self.assertIn("E004", wf_res.stderr)
            self.assertIn("W002", wf_res.stdout)

            # 2. check_supply_chain.py ignores commented hashes, weak CODEOWNERS, and traversal slugs
            (root / "requirements.txt").write_text("# --hash=sha256:fake\nrequests==2.32.0\n", encoding="utf-8")
            (root / ".github" / "CODEOWNERS").write_text("/.github/ISSUE_TEMPLATE/ @docs\n", encoding="utf-8")
            sc_res = _run_script(SCRIPTS["check_supply_chain"], "--root", str(root))
            self.assertIn("WARN lockfile:", sc_res.stdout)
            self.assertIn("WARN codeowners:", sc_res.stdout)

            import importlib.util

            spec = importlib.util.spec_from_file_location("check_supply_chain_mod", SCRIPTS["check_supply_chain"])
            assert spec and spec.loader
            sc_mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(sc_mod)
            self.assertFalse(sc_mod.is_valid_repo_slug("../admin"))
            self.assertFalse(sc_mod.is_valid_repo_slug("owner/.."))
            self.assertTrue(sc_mod.is_valid_repo_slug("owner/repo-name"))

            # 3. check_guardrails.py detects Python sys.exit(1) blocking hook
            claude = root / ".claude"
            hooks = claude / "hooks"
            hooks.mkdir(parents=True)
            hook = hooks / "deny.py"
            hook.write_text("# block unsafe writes\nimport sys\nsys.exit(1)\n", encoding="utf-8")
            (claude / "settings.json").write_text(
                '{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"python3 $CLAUDE_PROJECT_DIR/.claude/hooks/deny.py"}]}]}}\n',
                encoding="utf-8",
            )
            gr_res = _run_script(SCRIPTS["check_guardrails"], "--root", str(root))
            self.assertIn("exit code 1 does NOT block", gr_res.stdout)

    def test_remaining_helper_scripts_edge_cases(self) -> None:
        import importlib.util

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1. check_py_typed.py rejects nested other/demo/py.typed & dangling symlink
            pkg = root / "src" / "demo"
            pkg.mkdir(parents=True)
            (pkg / "__init__.py").write_text("", encoding="utf-8")
            (pkg / "py.typed").write_text("", encoding="utf-8")
            dist = root / "dist"
            dist.mkdir()
            (dist / "dangling.whl").symlink_to(dist / "missing.whl")
            whl = dist / "demo-0.1.0-py3-none-any.whl"
            with zipfile.ZipFile(whl, "w") as zf:
                zf.writestr("other/demo/py.typed", "")
            pt_res = _run_script(SCRIPTS["check_py_typed"], "--root", str(root), "--dist", str(dist))
            self.assertEqual(pt_res.returncode, 1)
            self.assertIn("ERROR wheel:", pt_res.stdout)

            # 2. check_test_config.py recognizes pytest 9 [tool.pytest].addopts
            t_root = root / "t_pytest9"
            t_root.mkdir()
            (t_root / "pyproject.toml").write_text(
                '[tool.pytest]\naddopts = ["--cov=demo", "--cov-fail-under=85"]\n'
                "[tool.coverage.run]\nbranch = true\n",
                encoding="utf-8",
            )
            tc_res = _run_script(SCRIPTS["check_test_config"], "--root", str(t_root), "--strict")
            self.assertEqual(tc_res.returncode, 0, tc_res.stderr)

            # 3. check_ruff_config.py does not false-warn preview rules on select = ["E", "W", "F", "S"]
            r_root = root / "t_ruff"
            r_root.mkdir()
            (r_root / "pyproject.toml").write_text(
                '[project]\nname = "demo"\nrequires-python = ">=3.11"\n'
                '[tool.ruff.lint]\nselect = ["E", "W", "F", "S"]\nignore = ["E501"]\n',
                encoding="utf-8",
            )
            rf_res = _run_script(SCRIPTS["check_ruff_config"], "--root", str(r_root), "--strict")
            self.assertEqual(rf_res.returncode, 0, rf_res.stderr)

            # 4. check_precommit_config.py handles non-UTF-8 cleanly (exit 2, no traceback)
            bad_pc = root / "bad-precommit.yaml"
            bad_pc.write_bytes(b"\xff\xfe\x00invalid")
            pc_res = _run_script(SCRIPTS["check_precommit_config"], str(bad_pc))
            self.assertEqual(pc_res.returncode, 2)
            self.assertNotIn("Traceback", pc_res.stderr)

            # 5. check_wheel.py ignores directory named fake.whl without IsADirectoryError
            w_dist = root / "w_dist"
            (w_dist / "fake.whl").mkdir(parents=True)
            cw_res = _run_script(SCRIPTS["check_wheel"], "--project-root", str(root), "--no-sdist", str(w_dist))
            self.assertEqual(cw_res.returncode, 1)
            self.assertNotIn("Traceback", cw_res.stderr)

            # 6. check_release_setup.py sorts 1.2.3 > 1.2.3rc1, ignores comments & accepts quoted SHAs
            rel_root = root / "t_rel"
            (rel_root / ".github" / "workflows").mkdir(parents=True)
            (rel_root / "pyproject.toml").write_text('[project]\nname = "demo"\nversion = "1.2.3"\n', encoding="utf-8")
            (rel_root / ".github" / "workflows" / "publish.yml").write_text(
                "# never pull_request_target\n"
                "on:\n  push:\n    tags: ['v*']\n"
                "permissions: {}\n"
                "jobs:\n"
                "  build:\n"
                "    permissions:\n      contents: read\n"
                "    steps:\n      - uses: 'actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd'\n"
                "  publish:\n"
                "    needs: [build]\n"
                "    environment: pypi\n"
                "    permissions:\n      id-token: write\n"
                "    steps:\n"
                "      - uses: 'actions/download-artifact@de0fac2e4500dabe0009e67214ff5f5447ce83dd'\n"
                "      - run: uv publish\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "init", "-q", str(rel_root)], check=True)
            subprocess.run(["git", "-C", str(rel_root), "config", "user.email", "t@example.com"], check=True)
            subprocess.run(["git", "-C", str(rel_root), "config", "user.name", "Test"], check=True)
            subprocess.run(["git", "-C", str(rel_root), "add", "."], check=True)
            subprocess.run(["git", "-C", str(rel_root), "commit", "-q", "-m", "init"], check=True)
            subprocess.run(["git", "-C", str(rel_root), "tag", "v1.2.3rc1"], check=True)
            subprocess.run(["git", "-C", str(rel_root), "tag", "v1.2.3"], check=True)
            rel_res = _run_script(SCRIPTS["check_release_setup"], "--repo", str(rel_root), "--strict")
            self.assertEqual(rel_res.returncode, 0, rel_res.stderr + rel_res.stdout)

            # 7. torch_target_version.py rejects invalid version / negative / truncated tokens cleanly
            for bad_args in (["encode", "2.10.1"], ["decode", "-1"], ["decode", "0x020a"]):
                tv_res = _run_script(SCRIPTS["torch_target_version"], *bad_args)
                self.assertEqual(tv_res.returncode, 2, f"Expected exit 2 for {bad_args}")
                self.assertNotIn("Traceback", tv_res.stderr)

            # 8. scan_crypto.py matches Windows DLLs, macOS Security.framework, and AWS-LC
            sc_spec = importlib.util.spec_from_file_location("scan_crypto_mod", SCRIPTS["scan_crypto"])
            assert sc_spec and sc_spec.loader
            scan_mod = importlib.util.module_from_spec(sc_spec)
            sc_spec.loader.exec_module(scan_mod)
            for lib in ("LIBCRYPTO-3-X64.DLL", "BCRYPT.DLL", "Security.framework"):
                self.assertIsNotNone(scan_mod.CRYPTO_LIB.search(lib), f"CRYPTO_LIB missed {lib}")
            self.assertIsNotNone(scan_mod.CRYPTO_SYM.search("AWSLC_version_string"))
            self.assertIsNotNone(scan_mod.CRYPTO_STR.search(b"AWS-LC 1.40.0"))


class TestPhase3HelperScriptHardening(unittest.TestCase):
    """Regression tests for Phase 3 helper-script parser bypasses, false positives, and edge bugs."""

    def test_check_workflows_per_job_perms_multiline_python_step_always_and_upper_sha(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf = root / ".github" / "workflows" / "ci.yml"
            wf.parent.mkdir(parents=True)
            wf.write_text(
                "name: ci\n"
                "on: [push, pull_request]\n"
                "jobs:\n"
                "  lint:\n"
                "    runs-on: ubuntu-latest\n"
                "    permissions:\n"
                "      contents: read\n"
                "    steps:\n"
                "      - uses: actions/checkout@DE0FAC2E4500DABE0009E67214FF5F5447CE83DD\n"
                "  test:\n"
                "    runs-on: ubuntu-latest\n"
                "    strategy:\n"
                "      matrix:\n"
                "        python-version: [\n"
                "          3.10,\n"
                "          3.12,\n"
                "        ]\n"
                "    steps:\n"
                "      - run: |\n"
                "          # on: pull_request_target\n"
                "          # permissions: {}\n"
                "          echo ok\n"
                "  all-checks-passed:\n"
                "    runs-on: ubuntu-latest\n"
                "    needs: [lint, test]\n"
                "    permissions: {}\n"
                "    steps:\n"
                "      - if: always()\n"
                "        run: echo done\n",
                encoding="utf-8",
            )
            res = _run_script(SCRIPTS["check_workflows"], "--repo", str(root))
            self.assertEqual(res.returncode, 1)
            self.assertIn("W001", res.stdout, "Sibling job without permissions: must trigger W001")
            self.assertIn("E002", res.stderr, "Multiline flow python-version 3.10 must trigger E002")
            self.assertIn("E003", res.stderr, "Step-level if: always() must not satisfy job-level E003")
            self.assertNotIn("E001", res.stderr, "Uppercase 40-hex SHA must be accepted")
            self.assertNotIn("W002", res.stdout, "Comment/block-scalar pull_request_target must be ignored")

            # Also verify same-indent block sequence under python-version triggers E002.
            wf.write_text(
                "name: ci2\n"
                "on: [push]\n"
                "permissions: {}\n"
                "jobs:\n"
                "  test:\n"
                "    runs-on: ubuntu-latest\n"
                "    strategy:\n"
                "      matrix:\n"
                "        python-version:\n"
                "        - 3.10\n"
                "    steps:\n"
                "      - run: echo ok\n",
                encoding="utf-8",
            )
            res2 = _run_script(SCRIPTS["check_workflows"], "--repo", str(root))
            self.assertEqual(res2.returncode, 1)
            self.assertIn("E002", res2.stderr)

    def test_check_supply_chain_comment_spoofing_partial_hash_docker_and_missing_gh(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            gh = root / ".github"
            wf = gh / "workflows"
            wf.mkdir(parents=True)
            (root / "SECURITY.md").write_text("# Security\n", encoding="utf-8")
            (root / "pyproject.toml").write_text(
                '[project]\nname = "demo"\n# exclude-newer = "2026-01-01"\n',
                encoding="utf-8",
            )
            (root / "requirements.txt").write_text(
                "pkg-a==1.0.0 \\\n    --hash=sha256:abcdef\n"
                "pkg-b==2.0.0\n",
                encoding="utf-8",
            )
            (gh / "dependabot.yml").write_text(
                "version: 2\n"
                "# package-ecosystem: 'pip'\n"
                "# cooldown:\n"
                "# groups:\n",
                encoding="utf-8",
            )
            (gh / "CODEOWNERS").write_text(
                "/.github/ @sec\n"
                "* @everyone\n",
                encoding="utf-8",
            )
            (wf / "ci.yml").write_text(
                "name: ci\n"
                "# codeql-action\n"
                "# gitleaks\n"
                "# cyclonedx\n"
                "on: [push]\n"
                "jobs:\n"
                "  t:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                '      - uses: "actions/checkout@v4"\n'
                "      - uses: docker://alpine:latest\n",
                encoding="utf-8",
            )
            res = _run_script(SCRIPTS["check_supply_chain"], "--root", str(root))
            self.assertNotIn("PASS dependabot-cooldown", res.stdout)
            self.assertNotIn("PASS dependabot-groups", res.stdout)
            self.assertNotIn("PASS dependabot-python", res.stdout)
            self.assertNotIn("PASS codeql", res.stdout)
            self.assertNotIn("PASS secret-scan-ci", res.stdout)
            self.assertNotIn("PASS sbom-provenance", res.stdout)
            self.assertNotIn("PASS freshness-window", res.stdout)
            self.assertIn("WARN lockfile:", res.stdout, "Partial --hash coverage must warn")
            self.assertIn("WARN codeowners-order:", res.stdout, "Trailing * override must warn")
            self.assertNotIn("PASS codeowners:", res.stdout, "Overridden CODEOWNERS must not PASS")
            self.assertIn("NOTE action-pinning:", res.stdout, "Quoted tag & unpinned docker:// must report")

            # Verify uppercase SHA, @sha256 docker digest, and consolidated actions/attest@ pass cleanly.
            (wf / "ci.yml").write_text(
                "name: ci\n"
                "on: [push]\n"
                "jobs:\n"
                "  t:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                '      - uses: "actions/checkout@DE0FAC2E4500DABE0009E67214FF5F5447CE83DD"\n'
                "      - uses: actions/attest@DE0FAC2E4500DABE0009E67214FF5F5447CE83DD\n"
                "      - uses: docker://alpine@sha256:" + ("a" * 64) + "\n",
                encoding="utf-8",
            )
            res_ok = _run_script(SCRIPTS["check_supply_chain"], "--root", str(root))
            self.assertNotIn("action-pinning:", res_ok.stdout)
            self.assertIn("PASS sbom-provenance:", res_ok.stdout)

            # Verify --github prints local checks even when gh is absent on PATH and exits 2.
            env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PATH": "/nonexistent"}
            res_gh = subprocess.run(
                [sys.executable, "-B", str(SCRIPTS["check_supply_chain"]), "--root", str(root), "--github"],
                capture_output=True,
                text=True,
                timeout=15,
                env=env,
                check=False,
            )
            self.assertEqual(res_gh.returncode, 2)
            self.assertIn("PASS security-policy:", res_gh.stdout)

    def test_check_guardrails_braced_var_events_subprocess_gitignore_and_strict(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            claude = root / ".claude"
            hooks = claude / "hooks"
            hooks.mkdir(parents=True)
            (hooks / "ok.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
            (hooks / "post.sh").write_text("#!/usr/bin/env bash\nexit 1\n", encoding="utf-8")
            (hooks / "pyfmt.py").write_text(
                "import subprocess\nsubprocess.run(['ruff', 'check', '--fix', '.'])\n",
                encoding="utf-8",
            )
            (root / ".gitignore").write_text("# .claude/settings.local.json\n", encoding="utf-8")
            (claude / "settings.json").write_text(
                '{"hooks":{'
                '"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"bash ${CLAUDE_PROJECT_DIR}/.claude/hooks/ok.sh"}]}],'
                '"SessionStart":[{"hooks":[{"type":"command","command":"bash ${CLAUDE_PROJECT_DIR}/.claude/hooks/post.sh"}]}],'
                '"PostToolUse":[{"matcher":"Edit","hooks":[{"type":"command","command":"\\"/usr/bin/env\\" python3.14 ${CLAUDE_PROJECT_DIR}/.claude/hooks/pyfmt.py"}]}]'
                "}}\n",
                encoding="utf-8",
            )
            res = _run_script(SCRIPTS["check_guardrails"], "--root", str(root), "--strict")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertNotIn("missing script", res.stdout, "Braced ${CLAUDE_PROJECT_DIR} must resolve")
            self.assertNotIn("exit code 1 does NOT block", res.stdout, "SessionStart is non-blockable")
            self.assertIn("ruff", res.stdout.lower(), "Python subprocess PostToolUse ruff --fix must warn")
            self.assertIn("settings.local.json", res.stdout, "Commented .gitignore entry must still warn")

    def test_check_py_typed_pep420_namespace_and_dot_slash_archive_prefix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sub = root / "src" / "myns" / "subpkg"
            sub.mkdir(parents=True)
            # No src/myns/__init__.py -> PEP 420 namespace package.
            (sub / "__init__.py").write_text("", encoding="utf-8")
            (sub / "py.typed").write_text("", encoding="utf-8")
            (root / "pyproject.toml").write_text('[project]\nname = "myns-subpkg"\n', encoding="utf-8")
            res = _run_script(SCRIPTS["check_py_typed"], "--root", str(root), "--source-only")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

            # Wheel with leading ./ prefix should match cleanly without stripping package chars.
            dist = root / "dist"
            dist.mkdir()
            whl = dist / "demo-0.1.0-py3-none-any.whl"
            with zipfile.ZipFile(whl, "w") as zf:
                zf.writestr("./demo/py.typed", "")
            pkg = root / "src" / "demo"
            pkg.mkdir(parents=True)
            (pkg / "__init__.py").write_text("", encoding="utf-8")
            (pkg / "py.typed").write_text("", encoding="utf-8")
            res_w = _run_script(SCRIPTS["check_py_typed"], "--root", str(root), "--package", "demo", "--dist", str(dist))
            self.assertEqual(res_w.returncode, 0, res_w.stdout + res_w.stderr)

    def test_check_test_config_standalone_pytest_toml_and_conflicts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Standalone pytest.toml with coverage addopts should pass --strict.
            (root / "pytest.toml").write_text(
                '[pytest]\naddopts = ["--cov=demo", "--cov-fail-under=85"]\n',
                encoding="utf-8",
            )
            (root / "pyproject.toml").write_text("[tool.coverage.run]\nbranch = true\n", encoding="utf-8")
            ok = _run_script(SCRIPTS["check_test_config"], "--root", str(root), "--strict")
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)

            # Dual pytest.toml + .pytest.toml + setup.cfg [coverage:run] must warn on both conflicts.
            (root / ".pytest.toml").write_text("[pytest]\n", encoding="utf-8")
            (root / "setup.cfg").write_text("[coverage:run]\nbranch = True\n", encoding="utf-8")
            bad = _run_script(SCRIPTS["check_test_config"], "--root", str(root), "--strict")
            self.assertEqual(bad.returncode, 1)
            self.assertIn("ERROR", bad.stderr)
            self.assertIn(".pytest.toml", bad.stderr)
            self.assertIn("WARN", bad.stderr)
            self.assertIn("setup.cfg", bad.stderr)

    def test_check_ruff_config_extend_ignore_brace_globs_and_standalone_ruff_toml(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tests").mkdir()
            (root / "tests" / "test_a.py").write_text("assert True\n", encoding="utf-8")
            (root / "ruff.toml").write_text(
                'target-version = "py311"\n'
                "[lint]\n"
                'select = ["E4", "E7", "E9", "F", "I", "B", "UP", "S"]\n'
                'extend-ignore = ["E501"]\n'
                "[lint.extend-per-file-ignores]\n"
                '"{tests,scripts}/*.py" = ["S101"]\n',
                encoding="utf-8",
            )
            ok = _run_script(SCRIPTS["check_ruff_config"], "--root", str(root), "--strict")
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)

            # Missing target-version should mention py311 and never dangling SKILL.md step 3.
            root2 = Path(tmp) / "no_tv"
            root2.mkdir()
            (root2 / "ruff.toml").write_text('[lint]\nselect = ["E4", "F"]\n', encoding="utf-8")
            res2 = _run_script(SCRIPTS["check_ruff_config"], "--root", str(root2))
            self.assertNotIn("SKILL.md step 3", res2.stderr)
            self.assertIn("py311", res2.stderr)

    def test_check_precommit_config_reordered_keys_comments_slash_branch_and_upper_sha(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / ".pre-commit-config.yaml"
            cfg.write_text(
                "repos:\n"
                "  - rev: feature/unstable\n"
                "    repo: https://github.com/pre-commit/mirrors-mypy.git\n"
                "    hooks:\n"
                "      - id: mypy\n"
                "        types_or: [typescript] # bad identify tag\n"
                "  - repo: https://github.com/astral-sh/ruff-pre-commit\n"
                "    hooks:\n"
                "      - id: ruff\n"
                "        args: # unindented block list\n"
                "        - --fix # inline comment\n"
                "        stages:\n"
                "        - push # legacy stage\n"
                "    rev: DE0FAC2E4500DABE0009E67214FF5F5447CE83DD\n",
                encoding="utf-8",
            )
            res = _run_script(SCRIPTS["check_precommit_config"], str(cfg))
            self.assertEqual(res.returncode, 1)
            self.assertIn("E002", res.stderr, "Slash branch feature/unstable before repo: must trigger E002")
            self.assertIn("E003", res.stderr, "Inline comment on types_or must still trigger E003")
            self.assertIn("W103", res.stderr, "mirrors-mypy.git suffix must trigger W103")
            self.assertIn("W105", res.stderr, "Unindented block stages must trigger W105")
            self.assertIn("W106", res.stderr, "Legacy push stage with inline comment must trigger W106")
            self.assertIn("N202", res.stdout, "Unindented block args --fix must trigger N202")
            self.assertNotIn("DE0FAC2E4500DABE0009E67214FF5F5447CE83DD", res.stderr)

    def test_check_wheel_skips_non_package_dirs_and_handles_dot_slash_sdist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dist = root / "dist"
            dist.mkdir()
            pkg = root / "src" / "demo"
            pkg.mkdir(parents=True)
            (pkg / "__init__.py").write_text("", encoding="utf-8")
            # Non-package directories with __init__.py & py.typed should not cause false wheel errors.
            for extra in ("docs", "testing", "examples", "scripts", "benchmarks"):
                d = root / extra
                d.mkdir()
                (d / "__init__.py").write_text("", encoding="utf-8")
                (d / "py.typed").write_text("", encoding="utf-8")
            whl = dist / "demo-0.1.0-py3-none-any.whl"
            with zipfile.ZipFile(whl, "w") as zf:
                zf.writestr("demo/__init__.py", "")
                zf.writestr("demo-0.1.0.dist-info/METADATA", "Name: demo\nVersion: 0.1.0\n")
                zf.writestr("demo-0.1.0.dist-info/WHEEL", "Wheel-Version: 1.0\n")
                zf.writestr("demo-0.1.0.dist-info/RECORD", "")
            sdist = dist / "demo-0.1.0.tar.gz"
            with tarfile.open(sdist, "w:gz") as tf:
                for member_name in ("./demo-0.1.0/pyproject.toml", "./demo-0.1.0/src/demo/__init__.py"):
                    info = tarfile.TarInfo(member_name)
                    info.size = 0
                    tf.addfile(info)
            res = _run_script(SCRIPTS["check_wheel"], "--project-root", str(root), str(dist))
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_check_release_setup_jobs_release_docker_oidc_isolation_and_upper_sha(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (root / "pyproject.toml").write_text('[project]\nname = "demo"\nversion = "1.0.0"\n', encoding="utf-8")
            (wf_dir / "publish.yml").write_text(
                "# PYPI_API_TOKEN\n"
                "on: [push]\n"
                "permissions:\n"
                "  id-token: write\n"
                "jobs:\n"
                "  release:\n"
                "    environment: pypi\n"
                "    steps:\n"
                "      - uses: actions/checkout@DE0FAC2E4500DABE0009E67214FF5F5447CE83DD\n"
                "      - uses: docker://alpine:latest\n"
                "      - run: uv publish\n",
                encoding="utf-8",
            )
            res = _run_script(SCRIPTS["check_release_setup"], "--repo", str(root))
            self.assertIn("WARN tag-trigger", res.stderr, "jobs.release must not spoof OK tag-trigger")
            self.assertIn("WARN oidc-isolation", res.stderr, "Top-level id-token: write must warn")
            self.assertIn("docker://alpine:latest", res.stderr, "Unpinned docker:// must warn")
            self.assertNotIn("DE0FAC2E4500DABE0009E67214FF5F5447CE83DD", res.stderr)
            self.assertNotIn("WARN legacy-token", res.stderr, "Commented token hint must be ignored")

    def test_scan_crypto_fips_banner_windows_syms_cafebabe_chunking_and_mocked_macho_pe(self) -> None:
        import importlib.util
        import struct
        import types

        spec = importlib.util.spec_from_file_location("scan_crypto_phase3", SCRIPTS["scan_crypto"])
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        # 1. Non-truncated -fips banner, AWS-LC, and no compile-time macro patterns.
        m_fips = mod.CRYPTO_STR.search(b"OpenSSL 3.5.0-fips 10 Mar 2026")
        self.assertIsNotNone(m_fips)
        self.assertEqual(m_fips.group(), b"OpenSSL 3.5.0-fips 10 Mar 2026")
        self.assertIsNone(mod.CRYPTO_STR.search(b"OPENSSL_IS_AWSLC"))
        self.assertIsNotNone(mod.CRYPTO_STR.search(b"aws-lc-fips-3.0"))

        # 2. Windows CNG & macOS symbols.
        for sym in ("BCryptGenRandom", "NCryptOpenStorageProvider", "CCCryptorCreate", "SecKeyCreateWithData"):
            self.assertIsNotNone(mod.CRYPTO_SYM.search(sym), f"CRYPTO_SYM missed {sym}")

        # 3. PEP 723 dependencies pinned with version bounds.
        src = SCRIPTS["scan_crypto"].read_text(encoding="utf-8")
        self.assertRegex(src, r"pyelftools>=")
        self.assertRegex(src, r"macholib>=")
        self.assertRegex(src, r"pefile>=")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 4. Java .class (0xCAFEBABE, major version 61) must fail as unrecognised (rc=1), not Mach-O.
            java_cls = root / "Demo.class"
            java_cls.write_bytes(b"\xca\xfe\xba\xbe\x00\x00\x00\x3d" + b"\x00" * 32)
            r_java = _run_script(SCRIPTS["scan_crypto"], str(java_cls))
            self.assertEqual(r_java.returncode, 1)
            self.assertIn("unrecognised object file format", r_java.stderr)

            # 5. ELF magic with missing pyelftools must return exit code 2 (missing optional dep).
            if importlib.util.find_spec("elftools") is None:
                elf = root / "fake.so"
                elf.write_bytes(b"\x7fELF" + b"\x00" * 64)
                r_elf = _run_script(SCRIPTS["scan_crypto"], str(elf))
                self.assertEqual(r_elf.returncode, 2, r_elf.stderr)

            # 6. Chunked _scan_strings finds banner straddling the 1 MiB chunk boundary.
            big = root / "chunked.bin"
            boundary = mod._SCAN_CHUNK_BYTES - 8
            big.write_bytes((b"\x00" * boundary) + b"OpenSSL 3.5.0-fips 10 Mar 2026\x00" + (b"\x00" * 1024))
            rep = mod.Report(big, "ELF")
            mod._scan_strings(big, rep)
            self.assertIn("OpenSSL 3.5.0-fips 10 Mar 2026", rep.banners)

            # 7. Mocked 64-bit Mach-O nlist_64 + lazy/upward dylib parsing.
            macho_bin = root / "fake64.dylib"
            strtab = b"\x00_EVP_DigestInit_ex\x00_AWSLC_version_string\x00"
            nlist64 = struct.Struct("<IBBHQ")
            # Symbol 1: undefined imported (_EVP_DigestInit_ex), Symbol 2: defined (_AWSLC_version_string)
            syms = nlist64.pack(1, 0x01, 0, 0, 0) + nlist64.pack(20, 0x0F, 1, 0, 0x1000)
            macho_bin.write_bytes(b"\xcf\xfa\xed\xfe" + b"\x00" * 28 + syms + strtab)
            symoff, stroff = 32, 32 + len(syms)

            fake_mach_o = types.ModuleType("macholib.mach_o")
            fake_mach_o.LC_LOAD_DYLIB = 0xC
            fake_mach_o.LC_LOAD_WEAK_DYLIB = 0x80000018
            fake_mach_o.LC_REEXPORT_DYLIB = 0x8000001F
            fake_mach_o.LC_LAZY_LOAD_DYLIB = 0x20
            fake_mach_o.LC_LOAD_UPWARD_DYLIB = 0x80000023
            fake_mach_o.LC_SYMTAB = 0x2
            fake_mach_o.MH_MAGIC_64 = 0xFEEDFACF
            fake_mach_o.MH_CIGAM_64 = 0xCFFAEDFE

            class _FakeHeader:
                MH_MAGIC = 0xFEEDFACF
                endian = "<"
                offset = 0
                commands = [
                    (types.SimpleNamespace(cmd=0x20), None, b"/usr/lib/libcrypto.3.dylib\x00"),
                    (types.SimpleNamespace(cmd=0x80000023), None, b"/System/Library/Frameworks/Security.framework/Security\x00"),
                    (
                        types.SimpleNamespace(cmd=0x2),
                        types.SimpleNamespace(symoff=symoff, nsyms=2, stroff=stroff, strsize=len(strtab)),
                        b"",
                    ),
                ]

            fake_macho_mod = types.ModuleType("macholib.MachO")
            fake_macho_mod.MachO = lambda _p: types.SimpleNamespace(headers=[_FakeHeader()])
            fake_pkg = types.ModuleType("macholib")
            fake_pkg.mach_o = fake_mach_o

            # 8. Mocked PE with invalid UTF-8 bytes + delay-loaded BCRYPT.DLL.
            fake_pe_mod = types.ModuleType("pefile")

            class _FakePE:
                DIRECTORY_ENTRY_IMPORT = [
                    types.SimpleNamespace(
                        dll=b"libcrypto\xff.dll",
                        imports=[types.SimpleNamespace(name=b"EVP_sha256\xff")],
                    )
                ]
                DIRECTORY_ENTRY_DELAY_IMPORT = [
                    types.SimpleNamespace(
                        dll=b"BCRYPT.DLL",
                        imports=[types.SimpleNamespace(name=b"BCryptGenRandom")],
                    )
                ]
                DIRECTORY_ENTRY_EXPORT = types.SimpleNamespace(
                    symbols=[types.SimpleNamespace(name=b"OSSL_provider_load\xff")]
                )

                def __init__(self, _p: str) -> None:
                    pass

                def parse_data_directories(self) -> None:
                    pass

                def close(self) -> None:
                    pass

            fake_pe_mod.PE = _FakePE

            saved = {k: sys.modules.get(k) for k in ("macholib", "macholib.mach_o", "macholib.MachO", "pefile")}
            try:
                sys.modules["macholib"] = fake_pkg
                sys.modules["macholib.mach_o"] = fake_mach_o
                sys.modules["macholib.MachO"] = fake_macho_mod
                sys.modules["pefile"] = fake_pe_mod

                m_rep = mod._read_macho(macho_bin)
                self.assertIn("EVP_DigestInit_ex", m_rep.crypto_imported())
                self.assertIn("AWSLC_version_string", m_rep.crypto_defined())
                self.assertEqual(len(m_rep.crypto_needed()), 2)

                pe_bin = root / "fake.pyd"
                pe_bin.write_bytes(b"MZ" + b"\x00" * 62)
                p_rep = mod._read_pe(pe_bin)
                self.assertIn("BCRYPT.DLL", p_rep.crypto_needed())
                self.assertIn("BCryptGenRandom", p_rep.crypto_imported())
                self.assertTrue(any("OSSL_provider_load" in s for s in p_rep.crypto_defined()))
            finally:
                for k, v in saved.items():
                    if v is None:
                        sys.modules.pop(k, None)
                    else:
                        sys.modules[k] = v


class TestWebDevPhase3HelperScriptFixes(unittest.TestCase):
    """Targeted regression tests for all 7 Phase 3 web-repo helper-script fixes (AC-3.3)."""

    def test_check_workflows_gates_w003_to_pr_and_skips_block_scalar_python_version(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            # Non-PR deploy workflow with python-version: 3.10 inside a run: block scalar must pass --require-merge-group --strict
            (wf_dir / "deploy.yml").write_text(
                "name: deploy\n"
                "on:\n  push:\n    branches: [main]\n"
                "permissions: {}\n"
                "jobs:\n"
                "  deploy:\n"
                "    runs-on: ubuntu-latest\n"
                "    permissions:\n      contents: read\n"
                "    steps:\n"
                "      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd\n"
                "      - run: |\n"
                "          cat <<'EOF'\n"
                "          python-version: 3.10\n"
                "          EOF\n",
                encoding="utf-8",
            )
            res = _run_script(SCRIPTS["check_workflows"], "--repo", str(root), "--require-merge-group", "--strict")
            self.assertEqual(res.returncode, 0, f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}")
            self.assertNotIn("W003", res.stdout)
            self.assertNotIn("E002", res.stderr)

            # PR workflow lacking merge_group must still trigger W003
            (wf_dir / "pr.yml").write_text(
                "name: pr\n"
                "on: [pull_request]\n"
                "permissions: {}\n"
                "jobs:\n"
                "  t:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n      - run: echo ok\n",
                encoding="utf-8",
            )
            res2 = _run_script(SCRIPTS["check_workflows"], "--repo", str(root), "--require-merge-group", "--strict")
            self.assertEqual(res2.returncode, 1)
            self.assertIn("W003", res2.stdout)

    def test_check_release_setup_allows_isolated_github_release_contents_write(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (root / "pyproject.toml").write_text('[project]\nname = "demo"\nversion = "1.0.0"\n', encoding="utf-8")
            # Separate github-release job with contents: write (no id-token: write) passes --strict
            (wf_dir / "publish.yml").write_text(
                "on:\n  push:\n    tags: ['v*']\n"
                "permissions: {}\n"
                "jobs:\n"
                "  publish:\n"
                "    environment: pypi\n"
                "    permissions:\n      id-token: write\n"
                "    steps:\n      - run: uv publish\n"
                "  github-release:\n"
                "    needs: [publish]\n"
                "    permissions:\n      contents: write\n"
                "    steps:\n      - run: gh release create\n",
                encoding="utf-8",
            )
            res_ok = _run_script(SCRIPTS["check_release_setup"], "--repo", str(root), "--strict")
            self.assertEqual(res_ok.returncode, 0, res_ok.stdout + res_ok.stderr)

            # Co-locating contents: write + id-token: write in the same job MUST still warn
            (wf_dir / "publish.yml").write_text(
                "on:\n  push:\n    tags: ['v*']\n"
                "permissions: {}\n"
                "jobs:\n"
                "  publish:\n"
                "    environment: pypi\n"
                "    permissions:\n      id-token: write\n      contents: write\n"
                "    steps:\n      - run: uv publish\n",
                encoding="utf-8",
            )
            res_bad = _run_script(SCRIPTS["check_release_setup"], "--repo", str(root), "--strict")
            self.assertEqual(res_bad.returncode, 1)
            self.assertIn("contents-write", res_bad.stderr)

    def test_check_ruff_config_warns_missing_s_and_enforces_root_anchored_globs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "nested" / "sub").mkdir(parents=True)
            (root / "nested" / "sub" / "foo.py").write_text("x = 1\n", encoding="utf-8")
            (root / "nested" / "test_bar.py").write_text("assert True\n", encoding="utf-8")
            (root / "pyproject.toml").write_text(
                '[project]\nname = "demo"\nrequires-python = ">=3.11"\n'
                '[tool.ruff.lint]\nselect = ["E4", "F"]\n'
                '[tool.ruff.lint.per-file-ignores]\n'
                '"sub/foo.py" = ["F401"]\n'
                '"test_*.py" = ["S101"]\n',
                encoding="utf-8",
            )
            res = _run_script(SCRIPTS["check_ruff_config"], "--root", str(root), "--strict")
            self.assertEqual(res.returncode, 1)
            self.assertIn('omits "S"', res.stderr)
            self.assertIn("sub/foo.py", res.stderr, "Root-anchored slash glob must not silently match nested/sub/foo.py")
            self.assertNotIn("test_*.py", res.stderr, "Basename glob without / must match nested/test_bar.py")

    def test_check_precommit_config_require_sha_and_secret_hook_note(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / ".pre-commit-config.yaml"
            cfg.write_text(
                "repos:\n"
                "  - repo: https://github.com/astral-sh/ruff-pre-commit\n"
                "    rev: v0.14.0\n"
                "    hooks:\n"
                "      - id: ruff-check\n",
                encoding="utf-8",
            )
            res_sha = _run_script(SCRIPTS["check_precommit_config"], str(cfg), "--require-sha", "--strict")
            self.assertEqual(res_sha.returncode, 1)
            self.assertIn("W107", res_sha.stderr)
            self.assertIn("N203", res_sha.stdout)

            cfg.write_text(
                "repos:\n"
                "  - repo: https://github.com/pre-commit/pre-commit-hooks\n"
                "    rev: de0fac2e4500dabe0009e67214ff5f5447ce83dd\n"
                "    hooks:\n"
                "      - id: detect-private-key\n",
                encoding="utf-8",
            )
            res_clean = _run_script(SCRIPTS["check_precommit_config"], str(cfg), "--require-sha", "--strict")
            self.assertEqual(res_clean.returncode, 0, res_clean.stdout + res_clean.stderr)
            self.assertNotIn("N203", res_clean.stdout)

    def test_check_test_config_catches_cov_without_table_and_zero_fail_under(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root1 = Path(tmp) / "no_cov_table"
            root1.mkdir()
            (root1 / "pyproject.toml").write_text(
                '[tool.pytest.ini_options]\naddopts = "--cov=app"\n',
                encoding="utf-8",
            )
            r1 = _run_script(SCRIPTS["check_test_config"], "--root", str(root1))
            self.assertIn("--cov baked into pytest addopts", r1.stderr)
            self.assertIn("no coverage configuration found", r1.stderr)

            root2 = Path(tmp) / "zero_gate"
            root2.mkdir()
            (root2 / "pyproject.toml").write_text(
                '[tool.pytest.ini_options]\ntestpaths = ["tests"]\n'
                '[tool.coverage.run]\nbranch = true\n'
                '[tool.coverage.report]\nfail_under = 0\n',
                encoding="utf-8",
            )
            r2 = _run_script(SCRIPTS["check_test_config"], "--root", str(root2), "--strict")
            self.assertEqual(r2.returncode, 1)
            self.assertIn("fail_under = 0", r2.stderr)

    def test_check_supply_chain_renovate_dep_audit_per_ecosystem_and_dockerfile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Renovate + dep-audit workflow + hardened Dockerfile
            r1 = Path(tmp) / "renovate_app"
            (r1 / ".github" / "workflows").mkdir(parents=True)
            (r1 / "renovate.json").write_text('{"extends": ["config:recommended"]}\n', encoding="utf-8")
            (r1 / "uv.lock").write_text("version = 1\n", encoding="utf-8")
            (r1 / "SECURITY.md").write_text("# Security\n", encoding="utf-8")
            (r1 / ".dockerignore").write_text(".git\n.env\n", encoding="utf-8")
            (r1 / "Dockerfile").write_text(
                "FROM python:3.13-slim@sha256:" + ("a" * 64) + "\nUSER appuser\n",
                encoding="utf-8",
            )
            (r1 / ".github" / "workflows" / "dep-audit.yml").write_text(
                "name: dep-audit\non: [pull_request]\njobs:\n  a:\n    steps:\n      - run: uvx --from pip-audit==2.9.0 pip-audit -r req.txt\n",
                encoding="utf-8",
            )
            res1 = _run_script(SCRIPTS["check_supply_chain"], "--root", str(r1))
            self.assertNotIn("FAIL dependabot-config", res1.stdout)
            self.assertIn("PASS dependency-updates: Renovate config", res1.stdout)
            self.assertIn("PASS dep-audit:", res1.stdout)
            self.assertIn("PASS dockerfile-user:", res1.stdout)
            self.assertIn("PASS dockerfile-base-pin:", res1.stdout)
            self.assertIn("PASS dockerignore:", res1.stdout)

            # 2. Per-ecosystem cooldown/groups + unhardened Dockerfile
            r2 = Path(tmp) / "partial_dep"
            (r2 / ".github").mkdir(parents=True)
            (r2 / "uv.lock").write_text("version = 1\n", encoding="utf-8")
            (r2 / ".github" / "dependabot.yml").write_text(
                "version: 2\nupdates:\n"
                "  - package-ecosystem: uv\n    directory: /\n    cooldown:\n      default-days: 7\n    groups:\n      all:\n        patterns: ['*']\n"
                "  - package-ecosystem: github-actions\n    directory: /\n",
                encoding="utf-8",
            )
            (r2 / "Dockerfile").write_text("FROM python:3.13-slim\nCMD ['python']\n", encoding="utf-8")
            res2 = _run_script(SCRIPTS["check_supply_chain"], "--root", str(r2))
            self.assertIn("WARN dependabot-cooldown: cooldown missing on ecosystem block(s): github-actions", res2.stdout)
            self.assertIn("WARN dependabot-groups: groups missing on ecosystem block(s): github-actions", res2.stdout)
            self.assertIn("WARN dockerfile-user:", res2.stdout)
            self.assertIn("WARN dockerignore:", res2.stdout)
            self.assertIn("NOTE dockerfile-base-pin:", res2.stdout)

    def test_check_guardrails_python_return1_ruff_stop_hook_and_stderr_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            claude = root / ".claude"
            hooks = claude / "hooks"
            hooks.mkdir(parents=True)
            (root / ".gitignore").write_text(".claude/settings.local.json\n", encoding="utf-8")
            (root / "AGENTS.md").write_text("# Rules\n", encoding="utf-8")
            (root / ".pre-commit-config.yaml").write_text("repos: []\n", encoding="utf-8")
            # Python PreToolUse hook containing `return 1` in a helper function must NOT false-positive
            (hooks / "pre.py").write_text("def count():\n    return 1\n", encoding="utf-8")
            # Stop hook running ruff & pytest with executable stop_hook_active guard must NOT false-warn
            (hooks / "stop.py").write_text(
                "import json, subprocess, sys\n"
                "data = json.load(sys.stdin)\n"
                "if data.get('stop_hook_active'):\n"
                "    sys.exit(0)\n"
                "subprocess.run(['ruff', 'check', '.'], check=False)\n"
                "subprocess.run(['pytest'], check=False)\n",
                encoding="utf-8",
            )
            (claude / "settings.json").write_text(
                '{"hooks":{'
                '"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"python3 $CLAUDE_PROJECT_DIR/.claude/hooks/pre.py"}]}],'
                '"Stop":[{"hooks":[{"type":"command","command":"python3 $CLAUDE_PROJECT_DIR/.claude/hooks/stop.py"}]}]'
                "}}\n",
                encoding="utf-8",
            )
            res_ok = _run_script(SCRIPTS["check_guardrails"], "--root", str(root), "--strict")
            self.assertEqual(res_ok.returncode, 0, f"stdout:\n{res_ok.stdout}\nstderr:\n{res_ok.stderr}")
            self.assertNotIn("exit code 1 does NOT block", res_ok.stdout)
            self.assertNotIn("parity gap", res_ok.stdout)

            # ERROR lines must route to stderr (not stdout)
            (claude / "settings.json").write_text('{"hooks":{"NotAnEvent":[]}}\n', encoding="utf-8")
            res_err = _run_script(SCRIPTS["check_guardrails"], "--root", str(root))
            self.assertEqual(res_err.returncode, 1)
            self.assertIn("ERROR", res_err.stderr)
            self.assertNotIn("ERROR", res_err.stdout)

    def test_post_audit_script_hardening_fixes(self) -> None:
        import re

        with tempfile.TemporaryDirectory() as tmp:
            # M-04: multi-stage Dockerfile USER bypass & stage alias handling in check_supply_chain.py
            r_df = Path(tmp) / "multistage"
            (r_df / ".github").mkdir(parents=True)
            (r_df / "uv.lock").write_text("version = 1\n", encoding="utf-8")
            (r_df / ".dockerignore").write_text(".git\n.env\n", encoding="utf-8")
            (r_df / "Dockerfile").write_text(
                "FROM python:3.13-slim@sha256:" + ("a" * 64) + " AS builder\n"
                "USER appuser\n"
                "FROM builder AS runtime\n"
                'CMD ["python"]\n',
                encoding="utf-8",
            )
            res_df = _run_script(SCRIPTS["check_supply_chain"], "--root", str(r_df))
            self.assertIn("WARN dockerfile-user:", res_df.stdout)
            self.assertIn("PASS dockerfile-base-pin:", res_df.stdout)

            # USER 0:1000 in final stage must still trigger WARN dockerfile-user
            (r_df / "Dockerfile").write_text(
                "FROM python:3.13-slim@sha256:" + ("a" * 64) + " AS runtime\n"
                "USER 0:1000\n",
                encoding="utf-8",
            )
            res_uid0 = _run_script(SCRIPTS["check_supply_chain"], "--root", str(r_df))
            self.assertIn("WARN dockerfile-user:", res_uid0.stdout)

            # M-05: dependabot.yml template from dependabot-and-cooldowns.md must pass check_supply_chain
            dep_doc = (
                REPO_ROOT / "skills/08-security/python-supply-chain-security/references/dependabot-and-cooldowns.md"
            ).read_text(encoding="utf-8")
            m = re.search(r"```yaml\n(.*?)```", dep_doc, re.DOTALL)
            self.assertIsNotNone(m)
            assert m is not None
            (r_df / ".github" / "dependabot.yml").write_text(m.group(1), encoding="utf-8")
            res_dep = _run_script(SCRIPTS["check_supply_chain"], "--root", str(r_df))
            self.assertNotIn("WARN dependabot-groups", res_dep.stdout)
            self.assertNotIn("WARN dependabot-cooldown", res_dep.stdout)

            # M-06: check_test_config.py warns on --cov in addopts with no coverage table and on nan
            r_tc = Path(tmp) / "cov_addopts"
            r_tc.mkdir()
            (r_tc / "pyproject.toml").write_text(
                '[tool.pytest.ini_options]\naddopts = ["--cov=app"]\n',
                encoding="utf-8",
            )
            res_tc = _run_script(SCRIPTS["check_test_config"], "--root", str(r_tc), "--strict")
            self.assertEqual(res_tc.returncode, 1)
            self.assertIn("without a positive coverage gate", res_tc.stderr)

            (r_tc / "pyproject.toml").write_text(
                '[tool.pytest.ini_options]\naddopts = ["--cov=app", "--cov-fail-under=nan"]\n',
                encoding="utf-8",
            )
            res_nan = _run_script(SCRIPTS["check_test_config"], "--root", str(r_tc), "--strict")
            self.assertEqual(res_nan.returncode, 1)
            self.assertIn("disables coverage enforcement", res_nan.stderr)

            # M-07: check_workflows.py catches unpinned sibling `uses:` right after `- run: |`
            r_wf = Path(tmp) / "wf_block"
            (r_wf / ".github" / "workflows").mkdir(parents=True)
            (r_wf / ".github" / "workflows" / "ci.yml").write_text(
                "name: CI\n"
                "on: [push]\n"
                "permissions: {}\n"
                "jobs:\n"
                "  test:\n"
                "    runs-on: ubuntu-latest\n"
                "    permissions:\n"
                "      contents: read\n"
                "    steps:\n"
                "      - run: |\n"
                "          echo hi\n"
                "        uses: actions/checkout@v4\n",
                encoding="utf-8",
            )
            res_wf = _run_script(SCRIPTS["check_workflows"], "--repo", str(r_wf))
            self.assertEqual(res_wf.returncode, 1)
            self.assertIn("E001", res_wf.stderr)

            # L-04: check_ruff_config.py warns when select=["ALL"] is paired with ignore=["S"]
            r_rf = Path(tmp) / "ruff_ignore_s"
            r_rf.mkdir()
            (r_rf / "pyproject.toml").write_text(
                '[tool.ruff.lint]\nselect = ["ALL"]\nignore = ["S"]\n',
                encoding="utf-8",
            )
            res_rf = _run_script(SCRIPTS["check_ruff_config"], "--root", str(r_rf), "--strict")
            self.assertEqual(res_rf.returncode, 1)
            self.assertIn('disables or omits "S"', res_rf.stderr)

    def test_read_only_audit_script_dos_and_bypass_fixes(self) -> None:
        import time

        with tempfile.TemporaryDirectory() as tmp:
            # 1. check_ruff_config.py: brace-bomb capped, out-of-repo glob rejected, ruff.toml audited, wildcard per-file S caught
            r_ruff = Path(tmp) / "ruff_dos"
            r_ruff.mkdir()
            (r_ruff / "app.py").write_text("x = 1\n", encoding="utf-8")
            brace_bomb = "{a,b}" * 25 + ".py"
            (r_ruff / "pyproject.toml").write_text(
                '[project]\nrequires-python = ">=3.11"\n[tool.ruff.lint]\nselect = ["E", "F", "S"]\n',
                encoding="utf-8",
            )
            (r_ruff / "ruff.toml").write_text(
                'target-version = "py311"\n'
                '[lint]\nselect = ["E", "F", "S"]\n'
                '[lint.per-file-ignores]\n'
                f'"{brace_bomb}" = ["E501"]\n'
                '"../../../../etc/passwd" = ["E501"]\n'
                '"*.py" = ["S"]\n',
                encoding="utf-8",
            )
            t0 = time.monotonic()
            res_r = _run_script(SCRIPTS["check_ruff_config"], "--root", str(r_ruff), "--strict")
            self.assertLess(time.monotonic() - t0, 2.0)
            self.assertEqual(res_r.returncode, 1)
            self.assertIn("escapes repo root", res_r.stderr)
            self.assertIn('disables "S"', res_r.stderr)

            # 2. check_py_typed.py: cyclic symlink does not crash, symlinked py.typed rejected
            r_pt = Path(tmp) / "pytyped_sym"
            (r_pt / "src" / "ns").mkdir(parents=True)
            (r_pt / "src" / "ns" / "loop").symlink_to(r_pt / "src")
            res_loop = _run_script(SCRIPTS["check_py_typed"], "--root", str(r_pt), "--source-only")
            self.assertNotIn("RecursionError", res_loop.stderr)
            outside = Path(tmp) / "outside_py_typed"
            outside.write_text("", encoding="utf-8")
            (r_pt / "src" / "pkg").mkdir()
            (r_pt / "src" / "pkg" / "__init__.py").write_text("", encoding="utf-8")
            (r_pt / "src" / "pkg" / "py.typed").symlink_to(outside)
            res_sym = _run_script(SCRIPTS["check_py_typed"], "--root", str(r_pt), "--package", "pkg", "--source-only")
            self.assertEqual(res_sym.returncode, 1)

            # 3. check_wheel.py: leading ./ in wheel member still flags LEAK_TOP_LEVELS
            r_whl = Path(tmp) / "whl_dotslash"
            (r_whl / "dist").mkdir(parents=True)
            whl_path = r_whl / "dist" / "demo-1.0.0-py3-none-any.whl"
            with zipfile.ZipFile(whl_path, "w") as zf:
                zf.writestr("demo/__init__.py", "")
                zf.writestr("./tests/test_leak.py", "")
                zf.writestr("demo-1.0.0.dist-info/METADATA", "Name: demo\n")
                zf.writestr("demo-1.0.0.dist-info/WHEEL", "Wheel-Version: 1.0\n")
                zf.writestr("demo-1.0.0.dist-info/RECORD", "")
            res_w = _run_script(SCRIPTS["check_wheel"], str(r_whl / "dist"))
            self.assertEqual(res_w.returncode, 1)
            self.assertIn("top-level 'tests' leaked", res_w.stderr)

            # 4. check_workflows.py: flow mapping uses, quoted write-all, and all-zero docker digest caught
            r_wf = Path(tmp) / "wf_bypass"
            (r_wf / ".github" / "workflows").mkdir(parents=True)
            (r_wf / ".github" / "workflows" / "ci.yml").write_text(
                'name: CI\n"on": [push]\n"permissions": "write-all"\n"jobs":\n  build:\n    runs-on: ubuntu-latest\n    steps:\n'
                '      - { uses: actions/checkout@v4 }\n'
                '      - uses: docker://alpine@sha256:' + ("0" * 64) + "\n",
                encoding="utf-8",
            )
            res_wf = _run_script(SCRIPTS["check_workflows"], "--repo", str(r_wf))
            self.assertEqual(res_wf.returncode, 1)
            self.assertIn("E004", res_wf.stderr)
            self.assertEqual(res_wf.stderr.count("E001"), 2)

            # 5. check_release_setup.py: environment must be on id-token job; sibling checkout after `- run: |` caught
            r_rel = Path(tmp) / "rel_env"
            (r_rel / ".github" / "workflows").mkdir(parents=True)
            (r_rel / "pyproject.toml").write_text('[project]\nname = "demo"\nversion = "1.0.0"\n', encoding="utf-8")
            (r_rel / ".github" / "workflows" / "release.yml").write_text(
                "name: Release\n"
                "on:\n  push:\n    tags: ['v*']\n"
                "permissions: {}\n"
                "jobs:\n"
                "  test:\n"
                "    runs-on: ubuntu-latest\n"
                "    environment: staging\n"
                "    steps:\n"
                "      - run: pytest\n"
                "  publish:\n"
                "    runs-on: ubuntu-latest\n"
                "    permissions:\n"
                "      id-token: write\n"
                "    steps:\n"
                "      - run: |\n"
                "          echo prep\n"
                "        uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd\n"
                "      - uses: pypa/gh-action-pypi-publish@ed0c53931b1dc9bd32cbe73a98c7f6766f8a527e\n",
                encoding="utf-8",
            )
            res_rel = _run_script(SCRIPTS["check_release_setup"], "--repo", str(r_rel))
            rel_out = res_rel.stdout + res_rel.stderr
            self.assertIn("WARN environment", rel_out)
            self.assertIn("WARN oidc-isolation", rel_out)

            # 6. check_supply_chain.py: ownerless CODEOWNERS, USER 00, and run-body codeql spoofing caught
            r_sc = Path(tmp) / "sc_bypass"
            (r_sc / ".github" / "workflows").mkdir(parents=True)
            (r_sc / "uv.lock").write_text("version = 1\n", encoding="utf-8")
            (r_sc / ".github" / "CODEOWNERS").write_text("/.github/\n", encoding="utf-8")
            (r_sc / ".dockerignore").write_text(".git\n", encoding="utf-8")
            (r_sc / "Dockerfile").write_text(
                "FROM python:3.13-slim@sha256:" + ("0" * 64) + "\nUSER 00\n",
                encoding="utf-8",
            )
            (r_sc / ".github" / "workflows" / "fake.yml").write_text(
                "name: Fake\non: [push]\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - run: |\n          echo codeql-action scorecard-action\n",
                encoding="utf-8",
            )
            res_sc = _run_script(SCRIPTS["check_supply_chain"], "--root", str(r_sc))
            self.assertIn("WARN codeowners:", res_sc.stdout)
            self.assertIn("WARN dockerfile-user:", res_sc.stdout)
            self.assertIn("NOTE dockerfile-base-pin:", res_sc.stdout)
            self.assertIn("WARN codeql:", res_sc.stdout)

            # 7. check_guardrails.py: comment-only stop_hook_active and .gitignore negation fail
            r_gr = Path(tmp) / "gr_bypass"
            (r_gr / ".claude" / "hooks").mkdir(parents=True)
            (r_gr / "AGENTS.md").write_text("# Rules\n", encoding="utf-8")
            (r_gr / ".pre-commit-config.yaml").write_text("repos: []\n", encoding="utf-8")
            (r_gr / ".gitignore").write_text("!.claude/settings.local.json\n", encoding="utf-8")
            (r_gr / ".claude" / "hooks" / "stop.py").write_text("# stop_hook_active ruff pytest\npass\n", encoding="utf-8")
            (r_gr / ".claude" / "settings.json").write_text(
                '{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"python3 $CLAUDE_PROJECT_DIR/.claude/hooks/stop.py"}]}]}}\n',
                encoding="utf-8",
            )
            res_gr = _run_script(SCRIPTS["check_guardrails"], "--root", str(r_gr), "--strict")
            self.assertEqual(res_gr.returncode, 1)
            self.assertIn("without a stop_hook_active guard", res_gr.stderr)
            self.assertIn("is not in .gitignore", res_gr.stdout)


if __name__ == "__main__":
    unittest.main()
