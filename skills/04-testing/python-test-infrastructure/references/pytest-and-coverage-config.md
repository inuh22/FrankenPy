# pytest & Coverage Configuration Deep Dive

## Config File Precedence Traps

Pytest stops searching at the **first** match in this order:
1. `pytest.toml` / `.pytest.toml` (pytest ≥ 9.0 — wins even if empty!)
2. `pytest.ini` / `.pytest.ini`
3. `pyproject.toml` (`[tool.pytest]` on pytest ≥ 9.0, or `[tool.pytest.ini_options]`)
4. `tox.ini` (`[pytest]`)
5. `setup.cfg` (`[tool:pytest]`)

Similarly, `.coveragerc` silently overrides `[tool.coverage.*]` in `pyproject.toml`. Keep **one** source of truth in `pyproject.toml` and verify with [`../scripts/check_test_config.py`](../scripts/check_test_config.py).

## Complete Single-Source `pyproject.toml` Template

```toml
[tool.pytest.ini_options]
minversion = "8.0"
testpaths = ["tests"]
addopts = ["-ra", "--strict-markers", "--strict-config"]
xfail_strict = true
filterwarnings = ["error"]
# FastAPI async suites (pytest-asyncio):
# asyncio_mode = "auto"
# Django suites (pytest-django):
# DJANGO_SETTINGS_MODULE = "config.settings.test"
markers = [
    "integration: tests requiring external services or PostgreSQL",
    "slow: tests taking > 1s",
]

[tool.coverage.run]
branch = true
source = ["app"]  # or ["src"] for publishable libraries
omit = ["**/migrations/*"]
parallel = true
relative_files = true
# If tests spawn subprocesses via coverage >= 7.10, add:
# patch = ["subprocess"]

[tool.coverage.report]
fail_under = 85
show_missing = true
exclude_also = [
    "if TYPE_CHECKING:",
    "raise NotImplementedError",
    "assert_never\\(",
]
```

## Proving Your Coverage Gate Works

Run `uv run coverage run -m pytest && uv run coverage combine && uv run coverage report` and verify that lowering coverage below `fail_under` actually exits non-zero (exit code `2` from `coverage.py`). Never rely on an untested threshold.
