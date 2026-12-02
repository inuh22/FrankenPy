# Ruff Rule Selection, Formatter Conflicts, and Legacy Migration

## Recommended Starter Rule Set (Security-Enabled)

```toml
[tool.ruff]
target-version = "py311"
line-length = 100
extend-exclude = ["**/migrations/**"]  # skip auto-generated Django/Alembic migrations

[tool.ruff.lint]
select = [
    "E4", "E7", "E9",  # pycodestyle errors (avoids formatter-conflicting E1xx preview rules)
    "F",     # pyflakes
    "I",     # isort import sorting
    "UP",    # pyupgrade (Python 3.11+ modernization)
    "B",     # flake8-bugbear (use Annotated[T, Depends(...)] in FastAPI to satisfy B008!)
    "SIM",   # flake8-simplify
    "S",     # flake8-bandit security checks (mandatory FrankenPy default)
    "T10",   # flake8-debugger (catches stray breakpoint()/pdb)
    "ASYNC", # flake8-async (catches blocking calls in async def web routes)
    "DTZ",   # flake8-datetimez (enforces timezone-aware UTC datetimes)
    "RUF",   # Ruff-specific rules
    # Framework-specific web rules — enable the one matching your stack:
    # "DJ",   # flake8-django (Django models/views/templates)
    # "FAST", # FastAPI route & dependency checks
]
ignore = ["E501"]  # owned by `ruff format`

[tool.ruff.lint.per-file-ignores]
"**/tests/**/*.py" = ["S101", "S105", "S106"]  # allow pytest assert & clearly synthetic test tokens
"**/test_*.py" = ["S101", "S105", "S106"]
```

## Avoiding Formatter Conflicts

Never enable `COM812`, `COM819`, `Q000`–`Q004`, `W191`, `E111`, `E114`, `E117`, `D203`, `D206`, or `D300` alongside `ruff format`. Always verify with [`../scripts/check_ruff_config.py`](../scripts/check_ruff_config.py).

## Migrating Off Black + Flake8 + isort + pyupgrade

1. Translate custom line length and known-first-party imports into `[tool.ruff]` / `[tool.ruff.lint.isort]`.
2. Delete `.flake8`, `.isort.cfg`, `[tool.black]`, `[tool.isort]`, and `[flake8]`/`[isort]` sections in `setup.cfg`/`tox.ini`.
3. Remove `black`, `flake8`, `flake8-*`, `isort`, `pyupgrade`, `autoflake` from `[dependency-groups]`.
4. Run `uv run ruff check --fix . && uv run ruff format .` in an isolated formatting commit, then verify `check_ruff_config.py --strict` passes.
