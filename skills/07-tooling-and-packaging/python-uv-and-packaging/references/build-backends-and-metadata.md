# PEP 517 Build Backends, PEP 621/639/735 Metadata, and Migrations

## Three-Axis Build-Backend Decision Guide

1. **Pure Python (`purelib`):**
   - Single `src/<pkg>` package, static version, `uv`-managed → **`uv_build`** (pin `requires = ["uv_build>=0.13,<0.14"]`, matching your installed `uv` line).
   - Needs dynamic VCS versioning (`hatch-vcs`), multiple packages, or custom build hooks → **`hatchling`**.
2. **Compiled C / C++ / Cython / Fortran (`platlib`):**
   - Existing Meson or clean C/Cython project → **`meson-python`** (see [`port-to-meson-python`](../../../../native-extensions/port-to-meson-python/SKILL.md)).
   - CMake / C++ / `nanobind` / CUDA → **`scikit-build-core`** (see [`port-to-scikit-build-core`](../../../../native-extensions/port-to-scikit-build-core/SKILL.md)).
3. **Rust (`platlib`):** **`maturin`** (Cargo + PyO3).

## Poetry / `setup.py` → Modern `pyproject.toml` Translation

- Replace `[tool.poetry.dependencies]` with standard PEP 621 `[project] dependencies`.
- Translate Poetry caret/tilde operators carefully:
  - `^1.2.3` → `>=1.2.3` (drop arbitrary `<2.0` upper caps unless a known breaking major exists)
  - `~1.2.3` → `>=1.2.3,<1.3` (only when minor-pinning is genuinely required)
- Move dev/test/lint dependencies into PEP 735 `[dependency-groups]` (`dev = [...]`, `test = [...]`), **never** `[project.optional-dependencies]`.
- Upgrade license metadata to **PEP 639**: `license = "Apache-2.0"` + `license-files = ["LICENSE", "NOTICE"]`, and remove legacy `License :: OSI Approved :: ...` classifiers.
- Validate metadata before building: `uvx --from validate-pyproject==0.24.1 validate-pyproject pyproject.toml`.

---
_SPDX-License-Identifier: Apache-2.0 — Conservatively distributed under the Apache License, Version 2.0 pending any future legal clarification. Direct file-level inspection confirmed zero copied lines from `tiran_agent-skills` (`choose-python-build-backend` & `modernize-python-metadata`, Apache-2.0, Copyright Christian Heimes), but because this file's build-backend taxonomy and Poetry translation checklist present structural provenance uncertainty relative to `tiran_agent-skills`, it is distributed under Apache-2.0 alongside FrankenPy's original PEP 517/621/639/735 synthesis. Apache-2.0 §4(b) modification note: aligned `uv_build>=0.13,<0.14` pin with `SKILL.md` and converted native-extension references into Markdown links (2026). See [LICENSES/Apache-2.0.txt](../../../../LICENSES/Apache-2.0.txt), [NOTICE](../../../../NOTICE), and [SOURCES.md](../../../../SOURCES.md)._
