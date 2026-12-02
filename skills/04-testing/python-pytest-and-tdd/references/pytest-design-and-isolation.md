# `pytest` Design, Fixture Isolation, and Mocking Boundaries

## 1. Behavioral Assertions & Determinism

- **Verify public behavior:** Assert return values, persisted database rows, emitted domain events, HTTP status/headers/JSON payloads, and exact exception types (`with pytest.raises(DomainError, match="..."):`) — never private `_helper` call counts.
- **Avoid tautological expectations:** Compute expected values from concrete reference cases or domain invariants rather than duplicating production logic inside the test.
- **Synchronize explicitly, never with `sleep()`:** Replace `time.sleep()` and `asyncio.sleep()` with `threading.Event`, `asyncio.Event`, `Barrier`, or an injectable fake clock.
- **Control randomness and ordering:** Seed PRNGs explicitly (`random.Random(42)`) and verify tests pass under randomized order (`pytest-randomly`).
- **Make `xfail` strict:** Always pass `strict=True` and an issue `reason="..."` (and set `xfail_strict = true` in `pyproject.toml`) so fixed tests cannot silently remain marked expected-to-fail.

## 2. Fixture Isolation & Environment Hygiene

- **Filesystem:** Use pytest's `tmp_path` fixture for all temporary files — never write to shared `/tmp/...` paths.
- **Environment & globals:** Use `monkeypatch.setenv()` / `monkeypatch.setattr()` so changes revert automatically after every test.
- **Fixture scope:** Default mutable fixtures to `scope="function"`; reserve `module`/`session` scopes for immutable read-only fixtures or database connections wrapped in per-test transaction rollbacks.
- **No accidental network I/O:** Block or fake outbound network sockets in unit tests; isolate live integration tests behind `@pytest.mark.integration`.
- **Fail on unexpected warnings:** Configure `filterwarnings = ["error"]` in `pyproject.toml` so deprecation and runtime warnings in your own code are caught early; scope targeted ignores strictly to known third-party modules (e.g., `"ignore:.*:DeprecationWarning:some_upstream_pkg.*"`) rather than disabling warning enforcement globally.

## 3. Fakes, Patch Targeting & Parametrization

- **Prefer `Protocol` fakes over mock chains:** When a test requires chaining multiple `MagicMock` return values, write a small in-memory fake implementing your domain `Protocol`.
- **Patch where looked up (`unittest.mock` rule):** Patch `"my_pkg.billing.http_get"` (the importing module), not `"httpx.get"` (the defining library).
- **Parametrize equivalence partitions:** Cover empty, single, boundary maximum, malformed type, control-character/null-byte, and cross-tenant authorization cases with `@pytest.mark.parametrize(..., ids=...)`.
- **Keep each test focused:** Structure tests cleanly as Arrange → Act → Assert around one behavior so failures diagnose themselves immediately.

---
_Sources: Official `pytest` documentation (`fixtures`, `tmp_path`, `monkeypatch`, `parametrize`, `skipping`/`xfail`, `raises`), official Python `unittest.mock` documentation ("Where to patch"), and `agent-skills-standard/python-testing` (MIT)._
