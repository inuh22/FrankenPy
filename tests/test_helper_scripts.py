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
    "check_release_setup": REPO_ROOT / "skills/07-tooling-and-packaging/python-release-pipeline/scripts/check_release_setup.py",
    "check_wheel": REPO_ROOT / "skills/07-tooling-and-packaging/python-uv-and-packaging/scripts/check_wheel.py",
    "scan_crypto": REPO_ROOT / "skills/08-security/python-crypto-and-fips-audit/scripts/scan_crypto.py",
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


if __name__ == "__main__":
    unittest.main()
