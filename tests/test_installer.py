# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Juni (inuh22)
"""Isolated tests for FrankenPy's cross-platform install.py and install.sh wrapper."""

from __future__ import annotations

import ast
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
INSTALL_PY = REPO_ROOT / "install.py"
INSTALL_SH = REPO_ROOT / "install.sh"


def _run_py(*args: str, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, "-B", str(INSTALL_PY), *args],
        capture_output=True,
        text=True,
        timeout=20,
        env=env,
        check=False,
    )


def _run_sh(
    script: Path,
    *args: str,
    env_extra: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        ["sh", str(script), *args],
        capture_output=True,
        text=True,
        timeout=20,
        env=env,
        check=False,
    )


class TestInstallerStaticAndSecurity(unittest.TestCase):
    """Static syntax, Python 3.11 compatibility, and adversarial input guards."""

    def test_install_py_ast_311_and_no_shell_true(self) -> None:
        code = INSTALL_PY.read_text(encoding="utf-8")
        tree = ast.parse(code)
        ast.parse(code, feature_version=(3, 11))
        for node in ast.walk(tree):
            if isinstance(node, ast.ExceptHandler):
                self.assertIsNotNone(node.type, "Bare except in install.py")
            if isinstance(node, ast.keyword) and node.arg == "shell":
                if isinstance(node.value, ast.Constant):
                    self.assertNotEqual(node.value.value, True, "shell=True in install.py")

    def test_install_sh_posix_syntax(self) -> None:
        if shutil.which("sh") is None:
            self.skipTest("sh not available")
        res = subprocess.run(
            ["sh", "-n", str(INSTALL_SH)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_rejects_malicious_repo_url_ref_and_skill_names(self) -> None:
        bad_urls = (
            "file:///etc/passwd",
            "ext::sh -c id",
            "--upload-pack=id",
            "http://github.com/inuh22/FrankenPy.git",
            "https://user:pass@github.com/inuh22/FrankenPy.git",
            "https://github.com/inuh22/FrankenPy.git\n",
        )
        for url in bad_urls:
            with self.subTest(repo_url=url):
                res = _run_py("--dry-run", "--repo-url", url)
                self.assertEqual(res.returncode, 2, res.stdout + res.stderr)

        bad_refs = ("-evil", "../main", "a..b", "main//x", "/main", "main/", "main.lock", "main;id")
        for ref in bad_refs:
            with self.subTest(ref=ref):
                res = _run_py("--dry-run", "--ref", ref)
                self.assertEqual(res.returncode, 2, res.stdout + res.stderr)

        for bad_skill in ("../etc", "Bad_Name", "python-fips;id", "nonexistent-skill"):
            with self.subTest(extension=bad_skill):
                res = _run_py("--dry-run", "--no-core", "--extension", bad_skill)
                self.assertEqual(res.returncode, 2, res.stdout + res.stderr)

    def test_standalone_install_sh_rejects_bad_ref_and_raw_base(self) -> None:
        if shutil.which("sh") is None:
            self.skipTest("sh not available")
        with tempfile.TemporaryDirectory() as tmp:
            standalone = Path(tmp) / "frankenpy-install.sh"
            standalone.write_bytes(INSTALL_SH.read_bytes())

            for bad_ref in ("../evil", "-evil", "main;id", "v1.0.lock"):
                with self.subTest(ref=bad_ref):
                    res = _run_sh(standalone, "--ref", bad_ref)
                    self.assertEqual(res.returncode, 2, res.stdout + res.stderr)

            bad_base = _run_sh(
                standalone,
                "--dry-run",
                env_extra={"FRANKENPY_RAW_BASE": "file:///etc"},
            )
            self.assertEqual(bad_base.returncode, 2, bad_base.stdout + bad_base.stderr)


class TestInstallerBehavior(unittest.TestCase):
    """Functional tests for listing, dry-run, track selection, conflicts, and uninstall."""

    def test_list_reports_exact_31_7_6_counts(self) -> None:
        res = _run_py("--list")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("Core skills (31", res.stdout)
        self.assertIn("Optional extensions (7", res.stdout)
        self.assertIn("Native extensions (6", res.stdout)
        self.assertIn("fastapi-expert", res.stdout)
        self.assertIn("python-fips-140-3-audit", res.stdout)
        self.assertIn("python-free-threaded-concurrency", res.stdout)

    def test_dry_run_makes_zero_filesystem_changes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            proj.mkdir()
            res = _run_py("--agent", "claude", "--project-dir", str(proj), "--dry-run")
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse((proj / ".claude").exists())
            self.assertIn("31 installed", res.stdout)

            # Standalone dry-run with a non-existent managed checkout must not clone or create dirs.
            managed = Path(tmp) / "managed-frankenpy"
            res_clone = _run_py("--checkout-dir", str(managed), "--project-dir", str(proj), "--dry-run")
            self.assertEqual(res_clone.returncode, 0, res_clone.stderr)
            self.assertFalse(managed.exists())
            self.assertIn("[dry-run] clone", res_clone.stdout)

    def test_install_tracks_idempotency_conflicts_and_safe_uninstall(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            proj.mkdir()
            target = proj / ".agents" / "skills"

            # 1. Default install: exact 31 Core skills, all resolving ../../../GUARDRAILS.md.
            res1 = _run_py("--agent", "codex", "--project-dir", str(proj))
            self.assertEqual(res1.returncode, 0, res1.stderr)
            links = sorted(p for p in target.iterdir() if p.is_symlink())
            self.assertEqual(len(links), 31)
            for link in links:
                guardrails = (link.resolve() / "../../../GUARDRAILS.md").resolve()
                self.assertTrue(guardrails.is_file(), f"GUARDRAILS.md missing via {link.name}")

            # 2. Idempotent re-run reports 31 unchanged.
            res2 = _run_py("--agent", "codex", "--project-dir", str(proj))
            self.assertEqual(res2.returncode, 0, res2.stderr)
            self.assertIn("0 installed, 0 updated, 31 unchanged, 0 conflict(s)", res2.stdout)

            # 3. Selective extension + native install without core.
            ext_target = Path(tmp) / "custom-skills"
            res3 = _run_py(
                "--target",
                str(ext_target),
                "--no-core",
                "--extension",
                "python-fips-140-3-audit",
                "--native",
                "python-free-threaded-concurrency",
            )
            self.assertEqual(res3.returncode, 0, res3.stderr)
            installed_names = sorted(p.name for p in ext_target.iterdir() if p.is_symlink())
            self.assertEqual(
                installed_names,
                ["python-fips-140-3-audit", "python-free-threaded-concurrency"],
            )
            for link in ext_target.iterdir():
                guardrails = (link.resolve() / "../../GUARDRAILS.md").resolve()
                self.assertTrue(guardrails.is_file(), f"GUARDRAILS.md missing via {link.name}")

            # 4. --all installs all 44 skills; pre-existing user skill causes non-destructive conflict.
            all_target = Path(tmp) / "all-skills"
            all_target.mkdir()
            user_skill = all_target / "fastapi-expert"
            user_skill.mkdir()
            sentinel = user_skill / "custom.txt"
            sentinel.write_text("keep-me", encoding="utf-8")

            other_ext = Path(tmp) / "external-skill"
            other_ext.mkdir()
            (all_target / "my-private-skill").symlink_to(other_ext, target_is_directory=True)

            res_all = _run_py("--target", str(all_target), "--all")
            self.assertEqual(res_all.returncode, 1)
            self.assertIn("43 installed, 0 updated, 0 unchanged, 1 conflict(s)", res_all.stdout)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "keep-me")

            # 5. Safe --uninstall removes ONLY FrankenPy symlinks (43), keeping user dir + external link.
            res_rm = _run_py("--target", str(all_target), "--uninstall")
            self.assertEqual(res_rm.returncode, 0, res_rm.stderr)
            self.assertIn("43 removed, 2 non-FrankenPy entries kept", res_rm.stdout)
            self.assertTrue(sentinel.is_file())
            self.assertTrue((all_target / "my-private-skill").is_symlink())
            self.assertEqual(sorted(p.name for p in all_target.iterdir()), ["fastapi-expert", "my-private-skill"])

    def test_install_sh_local_wrapper_delegates_cleanly(self) -> None:
        if shutil.which("sh") is None:
            self.skipTest("sh not available")
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            proj.mkdir()
            res = _run_sh(INSTALL_SH, "--agent", "all", "--project-dir", str(proj))
            self.assertEqual(res.returncode, 0, res.stderr)
            for subdir in (".claude/skills", ".gemini/skills", ".agents/skills"):
                d = proj / subdir
                self.assertEqual(len(list(d.iterdir())), 31, f"Expected 31 skills in {subdir}")

    def test_standalone_install_sh_passes_curl_output_flag_before_double_dash(self) -> None:
        if shutil.which("sh") is None:
            self.skipTest("sh not available")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            standalone = tmp_path / "frankenpy-install.sh"
            standalone.write_bytes(INSTALL_SH.read_bytes())

            # Fake curl stub that strictly enforces `-o <path>` before `-- <url>`
            # and writes the local install.py to the requested `-o` path.
            fake_bin = tmp_path / "bin"
            fake_bin.mkdir()
            fake_curl = fake_bin / "curl"
            fake_curl.write_text(
                "#!/bin/sh\n"
                "set -eu\n"
                "out=''\n"
                "saw_dd=0\n"
                "while [ \"$#\" -gt 0 ]; do\n"
                "  case \"$1\" in\n"
                "    --) saw_dd=1; shift; break ;;\n"
                "    -o) out=\"$2\"; shift 2 ;;\n"
                "    -*) shift ;;\n"
                "    *) shift ;;\n"
                "  esac\n"
                "done\n"
                "if [ \"$saw_dd\" -ne 1 ] || [ -z \"$out\" ] || [ \"$#\" -ne 1 ]; then\n"
                "  printf 'bad curl args\\n' >&2\n"
                "  exit 6\n"
                "fi\n"
                f"cp -- '{INSTALL_PY}' \"$out\"\n",
                encoding="utf-8",
            )
            fake_curl.chmod(0o755)

            proj = tmp_path / "proj"
            proj.mkdir()
            env_extra = {"PATH": f"{fake_bin}:{os.environ.get('PATH', '')}"}
            res = _run_sh(
                standalone,
                "--source",
                str(REPO_ROOT),
                "--project-dir",
                str(proj),
                "--dry-run",
                env_extra=env_extra,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("31 installed", res.stdout)


if __name__ == "__main__":
    unittest.main()
