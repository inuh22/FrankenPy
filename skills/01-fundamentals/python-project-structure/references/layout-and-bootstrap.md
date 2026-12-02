# Package Layout, Public Surfaces, and Day-One Bootstrap

## Web App Layouts (Django & FastAPI) vs. Library `src/` Layout

- **Deployed FastAPI service:** Use `app/` at the repo root with `[tool.uv] package = false`, `.python-version`, `alembic/`, and `tests/`. Group routes, Pydantic schemas, and DB models by domain feature (`app/orders/`, `app/billing/`) once the app grows past a handful of files.
- **Deployed Django project:** Keep `manage.py`, `config/` (split `settings/base.py`, `settings/production.py`), cohesive Django apps (`accounts/`, `orders/`), and `tests/`.
- **Publishable libraries & CLIs (`src/` layout):** With a flat layout (`my_pkg/` at repo root), running `pytest` from the project root imports the working tree directly — masking missing package data (`py.typed`, templates), broken `pyproject.toml` build discovery, and undeclared dependencies. The `src/` layout forces tests to import the installed distribution.

## Curating `__init__.py` and `__all__`

```python
# src/my_package/__init__.py
from my_package._version import __version__
from my_package.client import Client
from my_package.errors import ClientError

__all__ = ["Client", "ClientError", "__version__"]
```

- Keep `__init__.py` side-effect-free (no network calls, no DB connections, no logging configuration).
- Put internal helpers in `_internal.py` / `_http.py` so users and type checkers know they carry no stability promise.

## Day-One Repository Bootstrap Checklist

1. **VCS hygiene:** Clean `git status` before scaffolding; verify no `.env`, credentials, or private keys exist.
2. **Name check:** Confirm target distribution name is free on PyPI and distinct from popular packages (avoid typosquat confusion).
3. **Core metadata files:**
   - `pyproject.toml` (`requires-python = ">=3.11"`, SPDX `license`, `[dependency-groups]`).
   - `LICENSE` (matching SPDX expression) and `SECURITY.md` (private vulnerability disclosure instructions).
   - `README.md` with install, quickstart, and supported Python versions.
   - `.gitignore` ignoring `.venv/`, `__pycache__/`, `dist/`, `build/`, `.coverage`, `.pytest_cache/`, `.mypy_cache/`, `.ruff_cache/`, `.env`, `.env.*`.
   - `src/<pkg>/py.typed` (empty file for typed libraries).
4. **Tooling baseline:** `uv.lock`, Ruff (`select` including `"S"`), one pinned CI type checker (`mypy` or `pyright`/`basedpyright`), and `pytest` with branch coverage.
