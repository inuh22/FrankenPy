# Python 3.11+ Idioms and Common Pitfalls

## High-Priority Pitfalls and Modern Fixes

| Pitfall | Failure Mode | Python 3.11+ Standard Fix |
|---|---|---|
| `def append_tag(tag, tags=[]):` | Default list is created once at function definition and mutated across calls | `def append_tag(tag: str, tags: list[str] \| None = None) -> list[str]: target = [] if tags is None else list(tags); target.append(tag); return target` |
| `datetime.utcnow()` | Returns a timezone-naive datetime; deprecated starting in Python 3.12 | `datetime.now(UTC)` (3.11+) or `datetime.now(timezone.utc)` |
| `isinstance(x, int)` before `isinstance(x, bool)` | `bool` is a subclass of `int`, so `True`/`False` match `int` checks | Test `isinstance(x, bool)` first when differentiating booleans from integers |
| `settings = Settings()` at module top level | Triggers I/O and crashes during test imports or CLI `--help` | Load lazily via `@lru_cache(maxsize=1) def get_settings() -> Settings:` and call `get_settings.cache_clear()` in test fixtures (`monkeypatch` + teardown) |
| `float` for money/prices (`0.1 + 0.2`) | Binary floating-point rounding drift in invoices/balances | Use `decimal.Decimal` or integer minor units (`total_cents: int`) |
| Blanket `from __future__ import annotations` | Postpones annotations to strings, breaking runtime inspection in Pydantic/FastAPI unless rebuilt; superseded by PEP 649 in Python 3.14+ | Use selectively only where forward references or `TYPE_CHECKING` imports require it |
| `random.choices(...)` for tokens or secrets | Mersenne Twister is non-cryptographic and predictable | `secrets.token_urlsafe(32)` / `secrets.choice(...)` |
| `yaml.load(text)` | Permits arbitrary Python object construction | `yaml.safe_load(text)` |
| `open(path)` without `with` or `encoding` | Leaks file descriptors on error and depends on platform locale defaults | `with path.open("r", encoding="utf-8") as fh:` |

## Everyday Pythonic Idioms

- **Guard clauses:** Reject invalid states at the top of a function so the main path stays unindented.
- **Comprehensions & generators:** Prefer clear comprehensions over `map`/`filter` lambdas, and pass generator expressions directly into `any(...)`, `all(...)`, and `sum(...)` to avoid unnecessary intermediate lists.
- **Deterministic cleanup:** Manage dynamic collections of files, locks, or clients with `contextlib.ExitStack`.
- **Identity vs equality:** Compare singletons with `is None` / `is not None` (never `== None`), and check non-empty collections with `if items:` rather than `if len(items) > 0:`.
- **Pragmatic abstraction:** Avoid single-use wrapper classes or helper functions until multiple concrete call sites justify a shared seam.

---
_License & Sources: Distributed under the MIT License ([LICENSES/MIT.txt](../../../../LICENSES/MIT.txt)). Official Python 3.11+ Language & Standard Library Documentation (`datetime`, `secrets`, `contextlib`, `pathlib`, PEP 649), `minhhh_agent-skills/python-dev` (Apache-2.0, Copyright 2026 Mark Proctor; conceptual lineage only), and `software-engineering-skills/python-anti-patterns` (MIT)._
