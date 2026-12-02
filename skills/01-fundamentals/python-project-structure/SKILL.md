---
name: python-project-structure
description: >-
  Organizing Python packages and applications cleanly: src/ layout, module
  cohesion, explicit __all__ public surfaces, private _modules, lightweight
  __init__.py, day-one repository scaffolding, and repository health audits.
  Use when creating a new Python project, reorganizing directories/modules,
  defining public package APIs, fixing circular imports, or auditing repo layout.
---

# Python Project Structure & Repository Health

Establish predictable package boundaries, clean imports, and day-one repository
hygiene. Read [`../../../GUARDRAILS.md`](../../../GUARDRAILS.md) before
scaffolding or moving files.

**Boundaries:** PEP 517 build backends and `uv` live in
[python-uv-and-packaging](../../07-tooling-and-packaging/python-uv-and-packaging/SKILL.md);
domain/ports-and-adapters architecture in
[python-architecture-and-design](../../02-architecture/python-architecture-and-design/SKILL.md);
CI workflows in
[python-ci-github-actions](../../07-tooling-and-packaging/python-ci-github-actions/SKILL.md).

## 1. Choose the Right Layout: Web App vs. Library (`src/`)

- **FastAPI / Starlette Web Apps (`[tool.uv] package = false`):** Place
  application code in `app/` (`main.py`, `config.py`, `db.py`, `routers/`,
  `services/`, `models/`, `schemas/`) alongside `alembic/` and `tests/` at the
  repository root.
- **Django Web Apps:** Keep `manage.py`, `config/` (`settings/`, `urls.py`,
  `wsgi.py`, `asgi.py`), domain Django apps (`orders/`, `accounts/`), and
  `tests/` cleanly separated at the repository root.
- **Installable Libraries & CLIs:** Default to **`src/<package_name>/`** (per
  the PyPA Packaging User Guide) so `pytest` always imports the installed
  distribution (catching missing `py.typed` and package data).

```text
# FastAPI web app layout        |  # Publishable library layout (src/)
my-web-app/                     |  my-library/
├── pyproject.toml (package=false) ├── pyproject.toml
├── uv.lock                     |  ├── uv.lock
├── .python-version             |  ├── README.md / LICENSE / SECURITY.md
├── alembic/                    |  ├── src/my_package/
├── app/                        |  │   ├── __init__.py  (__all__)
│   ├── main.py                 |  │   ├── py.typed
│   ├── routers/                |  │   └── _internal.py
│   └── services/               |  └── tests/
└── tests/                      |      └── test_domain.py
```

## 2. Module Cohesion & Import Hygiene

- **Explicit `__all__`:** Define `__all__` in package `__init__.py` and public
  modules (PEP 8) so static analyzers, IDE auto-imports, and users see the
  supported API.
- **Prefix private modules with `_`:** Put non-public helpers in `_impl.py` or
  `_compat.py` (PEP 8 naming convention); anything without a leading underscore
  signals public API stability.
- **Lightweight `__init__.py`:** Avoid heavy imports, I/O, or global state
  initialization in `__init__.py`. Keep startup fast and prevent circular
  imports.
- **Break circular imports structurally:** Move shared types/protocols to a leaf
  `types.py` or `protocols.py` module, or use `if TYPE_CHECKING:` for type-only
  references rather than hiding circular dependencies inside function bodies.

## 3. Day-One Scaffolding & Security Hygiene

Before publishing or scaffolding a new project:
1. Verify clean VCS working tree (`git status`).
2. Check PyPI name availability (and avoid typosquat-adjacent names).
3. Include `README.md`, `LICENSE` (matching SPDX in `pyproject.toml`),
   `SECURITY.md` (vulnerability reporting channel), `.gitignore` (covering
   `.env`, `.venv/`, `dist/`, `.coverage`), and `py.typed` for libraries.
4. Configure one mature pinned CI type checker (`mypy` or `pyright`/`basedpyright`
   — see [python-type-safety](../python-type-safety/SKILL.md)), Ruff with `"S"`
   rules, and `uv.lock`.

## 4. Repository Health Audit Checklist

When auditing an existing Python repository, check:
- Layout & packaging: `src/<package>/` layout for installable libraries/CLIs (or
  clean `app/` / Django `config/` layout for deployed web apps), `pyproject.toml`
  with `requires-python = ">=3.11"`, committed lockfile (`uv.lock` or
  `pylock.toml`).
- Quality gates: Ruff config, pinned static type checker, pytest with branch
  coverage.
- Security baseline: `SECURITY.md`, no committed `.env`/secrets, dependency
  auditing via `pip-audit` (hyphenated PyPA binary, never `pip audit`),
  Dependabot + CodeQL via
  [python-supply-chain-security](../../08-security/python-supply-chain-security/SKILL.md).

## References

- [Package Layout, Public Surfaces & Bootstrap Guide](references/layout-and-bootstrap.md)
- [Repository Health Audit Checklist](references/repo-health-checklist.md)

---
_License & Provenance: Distributed under the MIT License ([LICENSES/MIT.txt](../../../LICENSES/MIT.txt)). Consolidated from `software-engineering-skills/python-project-structure` (MIT), `tiran_agent-skills/bootstrap-python-project` (Apache-2.0, Copyright Christian Heimes; conceptual lineage only), `minhhh_agent-skills/python-project-health` (Apache-2.0, Copyright 2026 Mark Proctor; conceptual lineage only), PEP 8, and the official PyPA Packaging User Guide (`src` layout). See [SOURCES.md](../../../SOURCES.md)._
