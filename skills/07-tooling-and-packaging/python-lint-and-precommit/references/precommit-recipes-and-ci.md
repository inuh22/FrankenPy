# Pre-Commit Hook Recipes, `pre-push` Stage, and SHA-Pinned CI Mirror

## Recommended `.pre-commit-config.yaml`

Run `pre-commit autoupdate --freeze` after creating this file to replace tag comments with full 40-char commit SHAs:

```yaml
default_install_hook_types: [pre-commit, pre-push]

repos:
  - repo: https://github.com/pre-commit/pre-commit-hooks
    rev: <40-char-sha>  # v5.0.0
    hooks:
      - id: check-yaml
      - id: check-toml
      - id: check-json
      - id: end-of-file-fixer
      - id: trailing-whitespace
      - id: detect-private-key

  - repo: https://github.com/astral-sh/ruff-pre-commit
    rev: <40-char-sha>  # v0.14.0
    hooks:
      - id: ruff-check
        args: [--fix]
      - id: ruff-format

  - repo: https://github.com/abravalheri/validate-pyproject
    rev: <40-char-sha>  # v0.24.1
    hooks:
      - id: validate-pyproject

  - repo: local
    hooks:
      - id: mypy
        name: mypy (project venv)
        entry: uv run mypy src tests
        language: system
        pass_filenames: false
        stages: [pre-push]
```

## Hardened CI Mirror (Remediating SEC-15)

Never pin `actions/checkout` or `pre-commit/action` to mutable tags (`@v4`/`@v7`). Always pin to 40-char SHAs with `permissions: {}` and `persist-credentials: false`:

```yaml
name: pre-commit
on: [pull_request, push]
permissions: {}
jobs:
  pre-commit:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@<commit-sha>  # vX.Y.Z
        with:
          persist-credentials: false
      - uses: astral-sh/setup-uv@<commit-sha>  # vX.Y.Z
      - run: uv run pre-commit run --all-files --show-diff-on-failure
```
