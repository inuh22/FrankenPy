# Versioning, Keep a Changelog, and Unified Release Workflow Template

## Static vs Dynamic Versioning

| Mode | Mechanism | Bump Workflow |
|---|---|---|
| **Static (`pyproject.toml`)** | `version = "1.2.3"` + `uv version --bump minor` | Update `CHANGELOG.md` → run `uv version --bump ...` (updates `pyproject.toml` AND `uv.lock` together!) → commit → tag `v1.3.0` |
| **Dynamic (`hatch-vcs`)** | `dynamic = ["version"]` derived from git tags | Update `CHANGELOG.md` → commit → create annotated tag `git tag -a v1.3.0 -m "v1.3.0"` |

## Unified Hardened `.github/workflows/publish.yml`

```yaml
name: publish
on:
  push:
    tags: ["v*"]

permissions: {}

jobs:
  test:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@<commit-sha>  # vX.Y.Z
        with:
          persist-credentials: false
      - uses: astral-sh/setup-uv@<commit-sha>  # vX.Y.Z
        with:
          enable-cache: false
      - run: uv sync --locked
      - run: uv run pytest

  build-sdist:
    needs: [test]
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@<commit-sha>  # vX.Y.Z
        with:
          persist-credentials: false
      - uses: astral-sh/setup-uv@<commit-sha>  # vX.Y.Z
        with:
          enable-cache: false
      - run: uv build --sdist --out-dir dist
      - uses: actions/upload-artifact@<commit-sha>  # vX.Y.Z
        with:
          name: sdist
          path: dist/*.tar.gz

  build-wheels:
    needs: [build-sdist]
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: astral-sh/setup-uv@<commit-sha>  # vX.Y.Z
        with:
          enable-cache: false
      - uses: actions/download-artifact@<commit-sha>  # vX.Y.Z
        with:
          name: sdist
          path: sdist
      - run: uv build --wheel sdist/*.tar.gz --out-dir dist
      - run: cp sdist/*.tar.gz dist/
      - run: uvx --from twine==7.0.0 twine check --strict dist/*
      - uses: actions/upload-artifact@<commit-sha>  # vX.Y.Z
        with:
          name: release-dist
          path: dist/*

  publish-pypi:
    needs: [build-wheels]
    runs-on: ubuntu-latest
    environment:
      name: pypi
      url: https://pypi.org/p/example-pkg
    permissions:
      id-token: write
    steps:
      - uses: actions/download-artifact@<commit-sha>  # vX.Y.Z
        with:
          name: release-dist
          path: dist
      - uses: pypa/gh-action-pypi-publish@<commit-sha>  # v1.14.2+
        with:
          # Keep default skip-existing: false so accidental re-tags fail loudly instead of silently passing.
          attestations: true
```

---
_SPDX-License-Identifier: Apache-2.0 — Conservatively distributed under the Apache License, Version 2.0 pending any future legal clarification. Direct file-level inspection confirmed zero copied lines from `tiran_agent-skills/skills/secure-python-release-pipeline` (Apache-2.0, Copyright Christian Heimes), but because its split `build-sdist → build-wheels → publish-pypi` workflow structure presents provenance uncertainty relative to `tiran_agent-skills`, this file is distributed under Apache-2.0 alongside MIT concepts from `paldom_python-skills` (`Copyright (c) 2026 Paldom`) and FrankenPy additions (FrankenPy modifications (Apache-2.0 §4(b)): relocated under `extensions/python-release-pipeline/`, added pre-build `test` tag gate matching `SKILL.md`, removed silent `skip-existing: true`, and updated relative footer links). See [LICENSES/Apache-2.0.txt](../../../LICENSES/Apache-2.0.txt), [NOTICE](../../../NOTICE), and [SOURCES.md](../../../SOURCES.md)._
