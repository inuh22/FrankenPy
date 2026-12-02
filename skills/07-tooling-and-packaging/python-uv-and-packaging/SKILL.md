---
name: python-uv-and-packaging
description: >-
  Modern Python dependency management and packaging with uv and current PyPA
  standards (PEPs 517, 621, 639, 723, 735, 751): uv project, workspace, Docker
  multi-stage, and inline-script workflows, choosing PEP 517 build backends
  (uv_build vs hatchling vs compiled backends), modernizing pyproject.toml
  metadata, and verifying built wheels/sdists. Use when setting up uv or
  pyproject.toml, migrating off setup.py/Poetry, or verifying dist artifacts.
---

# Python `uv` & Modern Packaging (3.11+)

Package Python applications and libraries with `uv`, current PEP 621/639/735
metadata, committed lockfiles, and verified distribution artifacts. Read
[`../../../GUARDRAILS.md`](../../../GUARDRAILS.md) first.

**Boundaries:** Production Docker/Gunicorn/Uvicorn/Nginx deployment belongs in
[python-web-deployment](../python-web-deployment/SKILL.md); automated PyPI
releases and Trusted Publishing live in
[python-release-pipeline](../../../extensions/python-release-pipeline/SKILL.md); compiled
C/C++/CUDA build migrations in `../../../native-extensions/`; dependency
vulnerability auditing in
[python-supply-chain-security](../../08-security/python-supply-chain-security/SKILL.md).

## 0. Web Application vs. Publishable Library Mode

| Project Type | `[build-system]` | `[tool.uv]` / Layout | Artifact Audit |
| --- | --- | --- | --- |
| **Deployed Web App** (Django, FastAPI, Starlette) | Omit `[build-system]` unless installing as a wheel | Set `[tool.uv] package = false` with `app/` (FastAPI) or `<project>/manage.py` (Django) layout | Skip `check_wheel.py`; audit Docker image & `uv.lock` |
| **Publishable Library / CLI** | `uv_build` or `hatchling` (or compiled backend) | `src/<pkg>/` layout + PEP 561 `py.typed` | Build wheel/sdist (`uv build`) and run `scripts/check_wheel.py` |

```toml
# Minimal pyproject.toml for a deployed web app (no wheel build required)
[project]
name = "orders-web"
version = "0.1.0"
requires-python = ">=3.13"
dependencies = ["fastapi>=0.115", "uvicorn[standard]>=0.34", "sqlalchemy>=2.0"]

[dependency-groups]
dev = ["pytest>=8.4", "ruff>=0.14", "mypy>=1.18"]

[tool.uv]
package = false
```

## 1. Choosing the Right PEP 517 Build Backend (Libraries & Packaged Apps)

| Package Shape | Recommended Backend | Notes |
|---|---|---|
| Simple pure-Python `uv` package (static version, single `src/<pkg>`) | **`uv_build`** (`requires = ["uv_build>=0.13,<0.14"]`) | Fast, zero extra runtime deps; always upper-cap the build backend minor to match your `uv` line |
| Pure-Python library needing VCS/dynamic versioning (`hatch-vcs`) or custom build hooks | **`hatchling`** | Standard PyPA pure-Python workhorse |
| Compiled C/C++/Cython/Fortran extensions | **`meson-python`** or **`scikit-build-core`** | See `../../../native-extensions/` |
| Rust extensions | **`maturin`** | Native Cargo + PyO3 wheel builds |

## 2. Modern `pyproject.toml` Metadata (PEPs 621, 639, 735)

- **Python floor:** `requires-python = ">=3.11"` (Python 3.10 reached EOL Oct 2026).
- **PEP 639 SPDX license:** Use `license = "Apache-2.0"` (or `"MIT"`) +
  `license-files = ["LICENSE", "NOTICE"]` — drop deprecated `License ::` Trove
  classifiers once adopting PEP 639.
- **PEP 735 `[dependency-groups]`:** Put `pytest`, `ruff`, `mypy`, `coverage`
  in `[dependency-groups] dev = [...]` — **never** in
  `[project.optional-dependencies]`, which leaks dev tools into published wheel
  metadata.
- **Avoid arbitrary upper caps on runtime dependencies** (e.g., avoid
  `pydantic<3` unless a known breaking major exists).
- **Commit lockfiles:** Commit `uv.lock` (or PEP 751 `pylock.toml`) and install
  reproducibly via `uv sync --locked`. Consider `[tool.uv] exclude-newer` as a
  resolver freshness floor (see
  [python-supply-chain-security](../../08-security/python-supply-chain-security/SKILL.md)).

```toml
[build-system]
requires = ["hatchling>=1.27,<2"]
build-backend = "hatchling.build"

[project]
name = "example-pkg"
version = "0.1.0"
requires-python = ">=3.11"
license = "Apache-2.0"
license-files = ["LICENSE"]
dependencies = ["httpx>=0.28"]

[dependency-groups]
dev = ["pytest>=8.4", "ruff>=0.14", "mypy>=1.18"]
```

## 3. Supply-Chain & Artifact Verification

- **Install `uv` safely:** Prefer OS package managers, Homebrew, or checksum-
  verified release archives over blind `curl | sh`.
- **Pin `uvx` invocations:** Run `uvx --from pip-audit==2.10.1 pip-audit ...`
  in CI/scripts rather than unpinned `uvx pip-audit`.
- **Never install untrusted packages to inspect them:** Use
  `https://inspector.pypi.io` or inspect archives read-only.
- **Verify built wheels & sdists before release (publishable libraries only — skip for deployed web apps using `package = false`):** Run `uv build`, then audit
  with the bundled read-only checker (confirms `*.dist-info`, `py.typed` parity,
  no leaked `tests/`/`docs/`, and valid sdist):
  ```bash
  python3 scripts/check_wheel.py --project-root . dist
  ```

## References & Helper Script

- [PEP 517 Build Backends, PEP 621/639/735 Metadata & Migrations](references/build-backends-and-metadata.md)
- [`uv` Workspaces, Multi-Stage Docker Builds & PEP 723 Inline Scripts](references/uv-workspaces-and-docker.md)
- Read-only verifier: [`scripts/check_wheel.py`](scripts/check_wheel.py)

---
_License & Provenance: Distributed under the MIT License ([LICENSES/MIT.txt](../../../LICENSES/MIT.txt)). Consolidated from `paldom_python-skills/python-packaging` (MIT, Copyright Paldom), `tiran_agent-skills/choose-python-build-backend` & `modernize-python-metadata` (Apache-2.0, Copyright Christian Heimes; conceptual lineage only — see `references/build-backends-and-metadata.md` for Apache-2.0 reference), `software-engineering-skills/uv-package-manager` (MIT), and `agent-skills-standard/python-tooling` (MIT). See [SOURCES.md](../../../SOURCES.md)._
