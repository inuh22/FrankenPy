---
name: python-lint-and-precommit
description: >-
  Configuring pinned Ruff as the sole Python linter and formatter (with "S"
  flake8-bandit security rules enabled by default) and fast, drift-free
  .pre-commit-config.yaml hooks (Python + YAML/JSON/TOML/Markdown validation,
  secret scanning, pre-push local checks, and SHA-pinned CI mirroring). Use
  when configuring Ruff, migrating off Black/Flake8/isort, or setting up pre-commit.
---

# Python Linting (Ruff) & Pre-Commit Hooks

Use **Ruff** as the single pinned Python linter and formatter with security
rules (`"S"`) enabled out of the box, paired with fast local `.pre-commit-config.yaml`
hooks. Read [`../../../GUARDRAILS.md`](../../../GUARDRAILS.md) first.

**Boundaries:** Static type checkers live in
[python-type-safety](../../01-fundamentals/python-type-safety/SKILL.md); full CI
workflows in [python-ci-github-actions](../python-ci-github-actions/SKILL.md);
coding-agent tool hooks in
[python-agent-guardrails](../python-agent-guardrails/SKILL.md).

## 1. Pinned, Secure-by-Default Ruff Configuration

Never rely on Ruff's changing default rule set and never use `select = ["ALL"]`.
Pin Ruff in `[dependency-groups] dev` + `uv.lock`, set `target-version = "py311"`
(or inherit from `requires-python`), ignore `E501` (owned by `ruff format`),
and **enable `"S"` (flake8-bandit) by default**:

```toml
[tool.ruff]
target-version = "py311"
line-length = 100
extend-exclude = ["**/migrations/**"]  # skip auto-generated Django/Alembic migrations

[tool.ruff.lint]
# Add "DJ" (Django) or "FAST" (FastAPI), plus "ASYNC" and "DTZ" for web apps:
select = ["E4", "E7", "E9", "F", "I", "UP", "B", "SIM", "S", "T10", "ASYNC", "DTZ", "RUF"]
ignore = ["E501"]

[tool.ruff.lint.per-file-ignores]
"**/tests/**/*.py" = ["S101", "S105", "S106"]  # allow pytest assert & synthetic fixtures in tests only
"**/test_*.py" = ["S101", "S105", "S106"]
```

*(Note: For FastAPI routes, prefer `Annotated[T, Depends(...)]` and `Annotated[int, Query(...)]` over default `= Depends(...)` so Ruff `B008` stays enabled cleanly without global ignores.)*

Delete legacy `.flake8`, `.isort.cfg`, `[tool.black]`, and `[tool.isort]`
remnants so tools cannot drift, and audit with:

```bash
python3 scripts/check_ruff_config.py --root .
```

## 2. Hardened `.pre-commit-config.yaml` Design

- **Order Ruff lint before format:** Run `ruff-check` (with `--fix`) *before*
  `ruff-format` so auto-fixes are formatted in a single pass.
- **Pin & freeze hook `rev`s:** Pre-commit clones and executes hook repos — run
  `pre-commit autoupdate --freeze` to pin full 40-char commit SHAs.
- **Secret detection at commit time:** Include `detect-private-key` (and
  optionally `gitleaks`) as fast local feedback.
- **Never use archived `pre-commit/mirrors-prettier`:** Use Node-free
  formatters (`mdformat`, `taplo`, `yamllint`) or the maintained
  `rbubley/mirrors-prettier` scoped via `types_or: [yaml, markdown, json]`.
- **Keep commit stage fast (< 5s):** Put heavier project-environment checks
  (`uv run mypy`, fast `pytest`) on `stages: [pre-push]` and declare
  `default_install_hook_types: [pre-commit, pre-push]`.
- Audit configs read-only with:
  ```bash
  python3 scripts/check_precommit_config.py .pre-commit-config.yaml
  ```

## 3. Local Hooks Are Convenience — CI Is the Security Boundary

Developers and agents can bypass local hooks via `git commit --no-verify`.
Always enforce Ruff, secret scanning, and pre-commit checks in CI using
40-char SHA-pinned actions and `permissions: {}` (remediating upstream SEC-15;
see [`references/precommit-recipes-and-ci.md`](references/precommit-recipes-and-ci.md)).

## References & Helper Scripts

- [Ruff Rule Selection, Formatter Conflicts & Legacy Migration](references/ruff-rules-and-migration.md)
- [Pre-Commit Hook Recipes, `pre-push` Stage & SHA-Pinned CI Mirror](references/precommit-recipes-and-ci.md)
- Read-only auditors: [`scripts/check_ruff_config.py`](scripts/check_ruff_config.py), [`scripts/check_precommit_config.py`](scripts/check_precommit_config.py)

---
_License & Provenance: Distributed under the MIT License ([LICENSES/MIT.txt](../../../LICENSES/MIT.txt)). Consolidated from `paldom_python-skills/python-lint` & `python-precommit` (MIT, Copyright Paldom; added `"S"` security rule default and remediated SEC-15 unpinned `@v7` CI action) and `tiran_agent-skills/bootstrap-python-project` (Apache-2.0, Copyright Christian Heimes; conceptual lineage only). See [SOURCES.md](../../../SOURCES.md)._
