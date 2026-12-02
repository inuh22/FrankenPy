# PyPI Trusted Publishing, Privilege Gradients, and Release Hardening

## Why Split `sdist` → `wheels` → `publish`?

1. **Verifies sdist completeness:** Building wheels *from the sdist* guarantees downstream packagers (conda-forge, Linux distros) can actually build from the published sdist.
2. **Eliminates cache poisoning on release tags:** Setting `enable-cache: false` on `setup-uv` / `setup-python` prevents any stale or compromised cache entry from influencing release artifacts.
3. **Isolates OIDC credentials (`id-token: write`):** The `publish-pypi` job runs **no `actions/checkout`**, **no `setup.py`**, and **no repository scripts** — it only downloads verified artifacts and runs SHA-pinned `pypa/gh-action-pypi-publish`.

## PyPI Trusted Publisher Configuration Checklist

1. On PyPI (and TestPyPI), register a Trusted Publisher matching:
   - Owner + Repository name
   - Exact workflow filename (`publish.yml` — note `workflow_call` validates the *calling* workflow filename!)
   - Environment name (`pypi`)
2. In GitHub repo settings → Environments → `pypi`:
   - Require manual approval from designated maintainers.
   - Restrict deployment branches/tags to `v*` tags only.
3. Revoke all legacy `PYPI_API_TOKEN` / `TWINE_PASSWORD` secrets once OIDC publishing succeeds.
4. Keep **Core Metadata 2.5 tool floors**: `twine >= 7.0.0`, `pypa/gh-action-pypi-publish >= v1.14.2` (pinned by full 40-char SHA).
5. Enable `attestations: true` (default in recent `gh-action-pypi-publish`) to upload **PEP 740** digital attestations alongside your wheels and sdist.

---
_SPDX-License-Identifier: Apache-2.0 — Conservatively distributed under the Apache License, Version 2.0 pending any future legal clarification. Direct file-level inspection confirmed zero copied lines from `tiran_agent-skills/skills/secure-python-release-pipeline` (Apache-2.0, Copyright Christian Heimes), but because its multi-stage `sdist → wheels → no-checkout publish` hardening structure presents provenance uncertainty relative to `tiran_agent-skills`, this file is distributed under Apache-2.0 alongside MIT concepts from `paldom_python-skills` (`Copyright (c) 2026 Paldom`) and FrankenPy additions (FrankenPy modifications (Apache-2.0 §4(b)): relocated under `extensions/python-release-pipeline/` and updated relative footer links). See [LICENSES/Apache-2.0.txt](../../../LICENSES/Apache-2.0.txt), [NOTICE](../../../NOTICE), and [SOURCES.md](../../../SOURCES.md)._
