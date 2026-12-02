---
name: python-release-pipeline
description: >-
  Cutting and securely automating Python package releases to PyPI and GitHub
  Releases: static vs dynamic VCS versioning, uv.lock bump synchronization,
  Keep a Changelog, tag-triggered quality gates, split sdist -> wheels-from-sdist
  builds with enable-cache: false, isolated no-checkout OIDC Trusted Publisher
  job (PEP 740 attestations), human-gated pypi environment, and Core Metadata
  2.5 tool floors. Use when cutting releases or hardening publish workflows.
---

# Python Secure Release Pipeline (PyPI Trusted Publishing)

Ship verifiable Python releases using **privilege-gradient separation**,
**zero long-lived PyPI tokens**, **clean cache-free builds**, and **PEP 740
attestations**. Read [`../../GUARDRAILS.md`](../../GUARDRAILS.md) first.

**Boundaries:** Web-app Docker/PaaS deployment lives in
[python-web-deployment](../../skills/07-tooling-and-packaging/python-web-deployment/SKILL.md);
packaging metadata in
[python-uv-and-packaging](../../skills/07-tooling-and-packaging/python-uv-and-packaging/SKILL.md);
PR quality CI in
[python-ci-github-actions](../../skills/07-tooling-and-packaging/python-ci-github-actions/SKILL.md);
Dependabot, SBOMs, and supply-chain audits in
[python-supply-chain-security](../../skills/08-security/python-supply-chain-security/SKILL.md).

## 1. Privilege-Gradient Release Architecture

Never run build scripts, `setup.py`, or repository checkout inside a job that
holds `id-token: write` or `contents: write`:

1. **`test` (tag gate):** Runs quality + test suite on the tagged commit
   (`permissions: { contents: read }`).
2. **`build-sdist`:** Checks out tag (`persist-credentials: false`), builds
   **sdist only** with **`enable-cache: false`** (eliminates cache-poisoning
   paths from PR branches), uploads `sdist` artifact.
3. **`build-wheels`:** Downloads the built `sdist` (never builds from dirty
   checkout), builds wheels from the sdist (`uv build --wheel` or `cibuildwheel`
   for compiled packages) with `enable-cache: false`, runs `check_wheel.py` &
   `twine check` (`twine >= 7.0.0` for Core Metadata 2.5).
4. **`publish-pypi` (isolated, NO checkout):**
   - `environment: pypi` (protected with **required human reviewers** and tag
     deployment rules).
   - `permissions: { id-token: write }` **only** (no `contents: write`, no
     `actions/checkout`).
   - Downloads verified `dist/` artifacts and publishes via SHA-pinned
     `pypa/gh-action-pypi-publish` (`>= v1.14.2` for Core Metadata 2.5;
     `attestations: true` emits PEP 740 attestations automatically).
5. **`github-release` (optional, separate job):** Holds `contents: write` +
   `attestations: write` to attach release notes and GitHub Artifact Attestations.

## 2. Pre-Release Checklist & `uv.lock` Sync

- **Avoid `uv.lock` desync (the #1 release breaker):** When bumping a static
  version in `pyproject.toml`, run `uv lock --upgrade-package <pkg>` (or
  `uv version --bump minor`) and commit `uv.lock` **in the same commit** before
  tagging.
- **Dynamic versioning (`hatch-vcs`):** Derives version from annotated git tags
  (`v1.2.3`) — no version-bump commit needed, only changelog update + tag.
- **Revoke legacy tokens:** After verifying OIDC Trusted Publishing works,
  delete any `PYPI_API_TOKEN` / `TWINE_PASSWORD` secrets from GitHub and PyPI.
- **PyPI immutability & 14-day upload lock:** PyPI enforces two distinct
  protections — **(1)** new files cannot be uploaded to any existing release
  older than **14 days** (publish a new patch/minor version instead), and
  **(2)** deleted filenames/versions can **never** be re-uploaded. Always test
  packaging changes against TestPyPI first.
- Audit your repo read-only before tagging:
  ```bash
  python3 scripts/check_release_setup.py --repo . --strict
  ```

## References & Helper Script

- [Trusted Publishing, Privilege Gradients & Hardening](references/trusted-publishing-and-hardening.md)
- [Versioning, Changelogs & Complete Release Workflow Template](references/versioning-and-templates.md)
- Read-only auditor: [`scripts/check_release_setup.py`](scripts/check_release_setup.py)

---
_SPDX-License-Identifier: Apache-2.0 — Provenance: Conservatively distributed under the Apache License, Version 2.0 pending any future legal clarification. Synthesized from `paldom_python-skills/python-release` (MIT, Copyright (c) 2026 Paldom) and `tiran_agent-skills/secure-python-release-pipeline` (Apache-2.0, Copyright Christian Heimes). Direct file-level inspection confirmed zero copied lines from `tiran_agent-skills`, but because the multi-stage `sdist → wheels-from-sdist → no-checkout publish` workflow structure presents provenance uncertainty relative to `tiran_agent-skills`, this file is distributed under Apache-2.0 (FrankenPy modifications (Apache-2.0 §4(b)): relocated to `extensions/python-release-pipeline/`, eliminated all legacy `PYPI_API_TOKEN` publishing, added `uv.lock` desync & Core Metadata 2.5 floors, distinguished PyPI's 14-day release-upload lock from permanent deleted-filename immutability, and updated relative links). Note: `scripts/check_release_setup.py` is MIT (`Copyright (c) 2026 Paldom`). See [LICENSES/Apache-2.0.txt](../../LICENSES/Apache-2.0.txt), [NOTICE](../../NOTICE), and [SOURCES.md](../../SOURCES.md)._
