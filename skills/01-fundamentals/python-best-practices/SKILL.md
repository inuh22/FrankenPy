---
name: python-best-practices
description: >-
  Core Python 3.11+ coding standards: language safety, dataclasses and Pydantic
  v2 trust boundaries, SQLAlchemy 2.x conventions, public API and docstring
  hygiene, stdlib-first idioms, and secure coding defaults. Use when writing,
  refactoring, or modernizing Python modules, functions, classes, dataclasses,
  enums, docstrings, or value objects.
---

# Python Best Practices (3.11+ Baseline)

Write readable, maintainable, secure-by-default Python targeting **Python
3.11+**, explicitly gating `3.12+`, `3.13+`, `3.14+`, and `3.15+` syntax or
stdlib additions. Read [`../../../GUARDRAILS.md`](../../../GUARDRAILS.md)
before modifying repositories.

**Boundaries:** Static type-checker configuration lives in
[python-type-safety](../python-type-safety/SKILL.md); `asyncio` concurrency in
[python-async-concurrency](../../03-async/python-async-concurrency/SKILL.md);
Ruff/pre-commit in
[python-lint-and-precommit](../../07-tooling-and-packaging/python-lint-and-precommit/SKILL.md);
deep security threat models in
[python-secure-coding](../../08-security/python-secure-coding/SKILL.md).

## 1. Core Language Safety & Correctness

- **Avoid mutable default arguments:** Default optional collections to `None`
  (or `field(default_factory=list)` in dataclasses) and allocate a fresh
  container inside the function body.
- **Always use timezone-aware UTC timestamps:** Construct timestamps with
  `datetime.now(UTC)` (`datetime.UTC` added in Python 3.11; or
  `datetime.now(timezone.utc)`). Never call deprecated naive `datetime.utcnow()`.
- **Keep module imports side-effect-free:** Do not open database pools, call
  network APIs, parse `.env` files, or construct `Settings()` at import time;
  wire dependencies inside startup entrypoints or lazy factories.
- **Respect Python's `bool`/`int` hierarchy:** Because `bool` subclasses `int`
  in Python, check `isinstance(value, bool)` before `isinstance(value, int)`
  when branching on runtime types.
- **Design explicit function signatures:** Place boolean switches and optional
  configuration behind `*` (keyword-only parameters) so call sites stay clear
  and resistant to positional argument mistakes.
- **Separate CLI entrypoints from library code:** Guard executable scripts with
  `if __name__ == "__main__":` and keep core logic in importable functions.

## 2. Data Modeling & Modern Library Boundaries (3.11+)

- **Internal domain types:** Use `@dataclass(frozen=True, slots=True)` for
  compact immutable value objects, `enum.StrEnum` (Python 3.11+) for string
  enumerations, and `typing.NewType` to distinguish semantically different IDs
  (`AccountId` vs `InvoiceId`).
- **Untrusted external payloads:** Validate JSON, HTTP, CLI, and environment
  data at the boundary with **Pydantic v2** (`ConfigDict(extra="forbid")` on
  strict API request/command schemas; use `extra="ignore"` intentionally when
  consuming forward-compatible third-party webhook/event payloads), using
  `model_validate()` and `model_validate(..., from_attributes=True)` — never
  deprecated Pydantic v1 `.from_orm()`.
- **Monetary values:** Represent currency amounts as exact `decimal.Decimal`
  (quantized with explicit rounding) or integer minor units (`total_cents: int`
  + ISO 4217 currency code) — **never** binary `float`.
- **Modern ORM usage (SQLAlchemy 2.x):** Use `session.get(Model, pk)` and
  `select(Model)` — never legacy 1.x `session.query(Model).get(pk)`.
- **Type annotation syntax & version gates:**
  - Use PEP 585 / PEP 604 builtins (`list[str]`, `dict[str, int]`, `T | None`)
    instead of legacy `typing.List`/`typing.Optional`.
  - Use `from __future__ import annotations` selectively rather than globally:
    stringified annotations can break runtime reflection in Pydantic/FastAPI
    models unless rebuilt, and Python 3.14+ adopts PEP 649 deferred evaluation.
  - Label newer version requirements explicitly: PEP 695 generic syntax
    (`type Alias = ...`, `def f[T](...)`) requires **3.12+**;
    `warnings.deprecated()` requires **3.13+**.

```python
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import NewType, Self

InvoiceId = NewType("InvoiceId", str)


class InvoiceState(StrEnum):
    DRAFT = "draft"
    ISSUED = "issued"
    VOID = "void"


@dataclass(frozen=True, slots=True)
class InvoiceSnapshot:
    invoice_id: InvoiceId
    state: InvoiceState
    recorded_at: datetime

    @classmethod
    def create_draft(cls, invoice_id: InvoiceId) -> Self:
        return cls(
            invoice_id=invoice_id,
            state=InvoiceState.DRAFT,
            recorded_at=datetime.now(UTC),
        )
```

## 3. Readability, Stdlib-First Idioms & Docstrings

- **Reach for the standard library first:** `pathlib.Path`, `contextlib.ExitStack`,
  `itertools`, `collections.Counter`, and `functools.partial` cover most utility
  needs without extra dependencies.
- **Prefer flat control flow:** Validate preconditions early with guard clauses
  and early returns rather than deeply nested `if`/`else` blocks; wait for
  repeated real use cases before extracting a shared abstraction.
- **Write contract-focused docstrings:** On public classes and functions,
  document purpose, invariants, side effects, and raised exceptions concisely
  (Google or NumPy style); omit boilerplate docstrings on self-explanatory
  private helpers.

## 4. Secure-by-Default Coding Habits

- Generate tokens, nonces, and reset codes with `secrets` (never `random`).
- Parse YAML with `yaml.safe_load()` (never `yaml.load()`); never pass
  untrusted data to `eval()`, `exec()`, or `pickle.loads()`.
- Open files with explicit `encoding="utf-8"` inside `with` blocks, and defer
  untrusted path resolution or subprocess execution to
  [python-secure-coding](../../08-security/python-secure-coding/SKILL.md).

## References

- [Data Modeling, Boundaries & Public APIs](references/data-modeling-and-apis.md)
- [Python 3.11+ Idioms & Common Pitfalls](references/idioms-and-anti-patterns.md)

---
_License & Provenance: Distributed under the MIT License ([LICENSES/MIT.txt](../../../LICENSES/MIT.txt)). Consolidated from `agent-skills-standard/python-language` & `python-best-practices` (MIT), `minhhh_agent-skills/python-dev` (Apache-2.0, Copyright 2026 Mark Proctor; conceptual lineage only), `software-engineering-skills/python-code-style` & `python-anti-patterns` (MIT), official Python 3.11+ documentation (`dataclasses`, `datetime`, `enum`, `typing`, `secrets`, `pathlib`, PEPs 585/604/649/695), and official Pydantic v2 / SQLAlchemy 2.x documentation. See [SOURCES.md](../../../SOURCES.md)._
