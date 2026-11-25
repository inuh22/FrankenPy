# Ruff Rule Selection, Formatter Conflicts, and Legacy Migration

## Recommended Starter Rule Set (Security-Enabled)

```toml
[tool.ruff]
target-version = "py311"
line-length = 100

[tool.ruff.lint]
select = [
    "E4", "E7", "E9",  # pycodestyle errors (avoids formatter-conflicting E1xx preview rules)
    "F",    # pyflakes
    "I",    # isort import sorting
    "UP",   # pyupgrade (Python 3.11+ modernization)
    "B",    # flake8-bugbear
    "SIM",  # flake8-simplify
    "S",    # flake8-bandit security checks (mandatory FrankenPy default)
    "T10",  # flake8-debugger (catches stray breakpoint()/pdb)
    "RUF",  # Ruff-specific rules
]
ignore = ["E501"]  # owned by `ruff format`

[tool.ruff.lint.per-file-ignores]
"tests/**/*.py" = ["S101"]  # allow pytest assert in test files only
```

## Avoiding Formatter Conflicts

Never enable `COM812`, `COM819`, `Q000`–`Q004`, `W191`, `E111`, `E114`, `E117`, `D203`, `D206`, or `D300` alongside `ruff format`. Always verify with [`../scripts/check_ruff_config.py`](../scripts/check_ruff_config.py).

## Migrating Off Black + Flake8 + isort + pyupgrade

1. Translate custom line length and known-first-party imports into `[tool.ruff]` / `[tool.ruff.lint.isort]`.
2. Delete `.flake8`, `.isort.cfg`, `[tool.black]`, `[tool.isort]`, and `[flake8]`/`[isort]` sections in `setup.cfg`/`tox.ini`.
3. Remove `black`, `flake8`, `flake8-*`, `isort`, `pyupgrade`, `autoflake` from `[dependency-groups]`.
4. Run `uv run ruff check --fix . && uv run ruff format .` in an isolated formatting commit, then verify `check_ruff_config.py --strict` passes.
