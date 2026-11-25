# Type Checker Selection, Configuration, and Strictness Ratchet

## Choosing One Primary CI Checker

| Checker | Best Fit | Notes |
|---|---|---|
| **`mypy`** | Django (`django-stubs`), SQLAlchemy 2, Pydantic plugin users, broad ecosystem parity | Mature plugin API; strict mode catches untyped defs, implicit `Any`, and unused ignores. |
| **`pyright` / `basedpyright`** | Fast strict inference, zero-plugin pure Python & FastAPI/Pydantic v2 repos | `basedpyright` adds stricter defaults and baseline files for gradual adoption. |
| **`ty` / `Pyrefly`** | Opt-in fast local feedback or experimental Rust-checker evaluation | Confirm diagnostic parity before relying on either as a sole CI merge gate. |

Always pin your checker in `[dependency-groups] dev` and lock it in `uv.lock` so CI doesn't randomly break on checker releases.

## Starter Strict `mypy` Configuration (`pyproject.toml`)

```toml
[tool.mypy]
python_version = "3.11"
strict = true
warn_unreachable = true
enable_error_code = ["ignore-without-code", "redundant-expr", "truthy-bool"]

# Ratchet example for migrating legacy modules gradually:
[[tool.mypy.overrides]]
module = ["my_package.legacy.*"]
disallow_untyped_defs = false
```

## Starter `basedpyright` / `pyright` Configuration (`pyproject.toml`)

```toml
[tool.pyright]
pythonVersion = "3.11"
typeCheckingMode = "strict"
include = ["src", "tests"]
```

## Strictness Ratchet Rules

1. Never use bare `# type: ignore` — enable `ignore-without-code` so every suppression names its exact code (`# type: ignore[arg-type]`) plus a brief reason.
2. Never add `cast(T, x)` to hide a real type mismatch; narrow with `isinstance`, `TypeGuard`, or fix the upstream signature.
3. For legacy repos, tighten one package/module per PR and shrink the `overrides` list until it is empty.
4. Static types never validate runtime inputs — validate JSON/HTTP/env payloads at runtime with Pydantic v2.
