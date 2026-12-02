---
name: python-type-safety
description: >-
  End-to-end Python 3.11+ typing: precise type annotations (Protocol,
  TypedDict, TypeGuard, Self, assert_never, 3.12+ PEP 695 generics), selecting
  and pinning one CI static type checker (mypy, pyright, basedpyright, opt-in
  ty/Pyrefly) with a strictness ratchet, and shipping verified PEP 561 py.typed
  markers and .pyi stubs. Use when adding or fixing type hints, configuring a
  type checker, resolving type errors, or shipping typed libraries.
---

# Python Type Safety & PEP 561 Packaging

Use static types to catch interface and contract bugs before runtime — and
remember that **Python erases type annotations at runtime**, so static types
NEVER replace runtime validation (`Pydantic` / schema checks) on untrusted
external inputs. Read [`../../../GUARDRAILS.md`](../../../GUARDRAILS.md) first.

**Boundaries:** Ruff `ANN` style linting lives in
[python-lint-and-precommit](../../07-tooling-and-packaging/python-lint-and-precommit/SKILL.md);
CI matrix wiring in
[python-ci-github-actions](../../07-tooling-and-packaging/python-ci-github-actions/SKILL.md);
runtime validation of untrusted payloads in
[python-api-security](../../08-security/python-api-security/SKILL.md).

## 1. Python 3.11+ Annotation Design (Official `typing` & PEP Baseline)

- **Built-in generic & union syntax (PEPs 585 & 604):** Annotate with
  `list[str]`, `dict[str, int]`, and `str | None` instead of deprecated
  `typing.List`, `typing.Dict`, `typing.Optional`, or `typing.Union`.
- **Variance-safe function signatures:** Per `collections.abc` and `mypy`
  variance rules (`list` is invariant), type read-only inputs with abstract
  covariant interfaces (`Sequence[T]`, `Mapping[K, V]`, `Iterable[T]`) and
  return concrete collections (`list[T]`, `dict[K, V]`) unless intentionally
  exposing a read-only view.
- **Prefer `object` + narrowing over `Any` and `cast()`:** Use `object` for
  arbitrary values and narrow with `isinstance()`, `TypeGuard` (PEP 647), or
  `TypeIs` (**Python 3.13+**, PEP 742). Treat `typing.cast()` as a last resort
  (it performs zero runtime checking) and fix root type mismatches rather than
  masking them with bare `# type: ignore`.
- **Structural interfaces, fluent methods & exhaustiveness:**
  - Define seams with `typing.Protocol` (PEP 544) rather than rigid base classes.
  - Annotate fluent/classmethod return types with `typing.Self` (**3.11+**, PEP
    673 — never string `"Self"`).
  - Guard exhaustive `match` statements over `Literal`/`Enum`/union types with
    `typing.assert_never()` (**3.11+**).
- **Version-gated syntax:** Label PEP 695 (`type JsonDict = dict[str, object]`,
  `def head[T](items: Sequence[T]) -> T:`) explicitly as **Python 3.12+**.

```python
from collections.abc import Sequence
from typing import Literal, Protocol, Self, assert_never


class TimeSource(Protocol):
    def monotonic_seconds(self) -> float: ...


class FilterSpec:
    def __init__(self) -> None:
        self._page_size: int = 25

    def with_page_size(self, size: int) -> Self:
        self._page_size = size
        return self


def access_label(level: Literal["ro", "rw"]) -> str:
    match level:
        case "ro":
            return "read-only"
        case "rw":
            return "read-write"
        case unreachable:
            assert_never(unreachable)
```

## 2. Selecting & Pinning Your CI Type Checker

- **Applications & internal packages:** Pick **one** pinned primary checker as
  the CI gate so rules don't fight each other:
  - **`mypy`** (pinned in `[dependency-groups]` / `uv.lock`) when using
    Django (`django-stubs` plugin) or Pydantic (`pydantic.mypy` plugin).
    *(Note: **SQLAlchemy 2.x** provides native PEP 484 typing via `Mapped[...]`
    and `mapped_column()` — do **not** install the legacy SQLAlchemy 1.4 mypy
    plugin.)*
  - **`pyright` / `basedpyright`** when you want fast, strict inference for
    FastAPI (`Annotated[T, Depends(...)]`), Pydantic v2, and SQLAlchemy 2.x
    without plugin overhead.
  - **`ty` / `Pyrefly`** are fast opt-in Rust checkers — evaluate explicitly
    before making them a solo merge gate while diagnostics mature.
- **Strictness ratchet:** Turn on strict mode globally for new projects; for
  legacy codebases, enable strict checking per module via `[[tool.mypy.overrides]]`
  (or `pyright` `include` scopes) and ratchet forward in PRs. Never silence
  errors with bare `# type: ignore` — use specific codes (`# type: ignore[arg-type]`)
  with a brief reason.

## 3. Shipping Typed Libraries (PEP 561 & `.pyi` Stubs — Publishable Libraries Only)

Skip this section (and `scripts/check_py_typed.py`) for deployed web
applications (`[tool.uv] package = false`). For **publishable libraries**
consumed by downstream users (where consumers may run mypy, pyright, or other
checkers):
1. Ship an empty `src/<pkg>/py.typed` marker and confirm it lands in **both**
   the wheel and sdist using the bundled verifier:
   ```bash
   python3 scripts/check_py_typed.py --root .
   ```
2. For compiled extensions (`nanobind`, `pybind11`, `PyO3`, `Cython`), generate
   `.pyi` stubs during the build and verify them against the runtime binary with
   `uv run stubtest <pkg>` and `uv run pyright --verifytypes <pkg>`.
3. While apps gate on one primary checker, **published libraries** should test
   public-API stub compatibility across both `mypy` and `pyright` in CI.

## References & Helper Script

- [Type Checker Selection, Config & Strictness Ratchet](references/checker-selection-and-ratchet.md)
- [Shipping PEP 561 `py.typed`, Stub Generation & Verification](references/pep561-and-stubs.md)
- Read-only verifier: [`scripts/check_py_typed.py`](scripts/check_py_typed.py)

---
_License & Provenance: Distributed under the MIT License ([LICENSES/MIT.txt](../../../LICENSES/MIT.txt)). Consolidated from `paldom_python-skills/python-typing` (MIT, Copyright Paldom), `tiran_agent-skills/ship-type-information` (Apache-2.0, Copyright Christian Heimes; conceptual lineage only), `software-engineering-skills/python-type-safety` (MIT), and official Python `typing` / `mypy` / `Pyright` documentation (PEPs 544, 561, 585, 604, 647, 673, 695, 742). See [SOURCES.md](../../../SOURCES.md)._
