---
name: python-free-threaded-concurrency
description: >-
  Make a Python package work correctly on the free-threaded (no-GIL) CPython
  build (PEP 703 / PEP 779; cp313t/cp314t "t" ABI) and declare support so
  importing it does not silently re-enable the GIL. Covers pure-Python
  thread-safety audits (mutable global/class caches, contextvars vs
  threading.local, copy-on-write reads, locks), compiled-extension support
  declarations and borrowed-reference fixes, cp3Xt / 3.15+ abi3t wheels, and
  ThreadSanitizer + pytest-run-parallel testing. Use when porting Python
  packages or compiled extensions to free-threaded (no-GIL) CPython 3.13t/3.14t+.
---

# Python Free-Threaded (No-GIL) Concurrency

Free-threaded CPython (PEP 703; experimental in 3.13, officially supported from
**3.14** per PEP 779) runs without the GIL, executing Python threads in true
parallelism. Target the `3.14t` build. Code that was "accidentally thread-safe"
under the GIL can now race — and **data races in shared auth, session, or
tenant-cache state can cause cross-tenant data leakage or privilege escalation**.

Read [`../../GUARDRAILS.md`](../../GUARDRAILS.md) first. It governs
installs, builds, and never committing/pushing without approval.

**Scope & Boundaries:** Pure-Python packages need steps 1–3 and 8. Packages
shipping compiled extensions need all steps. For single-threaded `asyncio`, see
[python-async-concurrency](../../skills/03-async/python-async-concurrency/SKILL.md). For single
stable-ABI `abi3.abi3t` wheels (Python 3.15+, PEP 803 + PEP 793), pair this
skill with
[port-to-python-limited-api](../port-to-python-limited-api/SKILL.md).

## 1. Scope, Prior Work, and Strategy

- **Prior-work check (GUARDRAILS):** Search project issues/PRs and the
  ecosystem tracker (<https://py-free-threading.github.io/tracking/>) before
  starting.
- **Classify the package:** Pure Python → thread-safety audit only. Compiled
  extension → full workflow. List every compiled module and native C/Rust
  dependency (a non-reentrant native dependency blocks safe parallelism).
- **Pick a wheel strategy:** Version-specific `cp314t` (and `cp313t` if
  required) wheels today, or a single `abi3.abi3t` wheel once 3.15 is your
  floor.

## 2. Get a Free-Threaded Interpreter & Baseline

```bash
uv python install 3.14t            # 3.14t is the baseline; 3.13t was experimental
uv run --python 3.14t python -c "import sys; print(sys._is_gil_enabled())"   # -> False
```

Import your package and watch for `"The global interpreter lock (GIL) has been
enabled to load module ..."`. `sysconfig.get_config_var("Py_GIL_DISABLED") == 1`
is the build-time check; `sys._is_gil_enabled()` is the runtime check.

## 3. Pure-Python Thread-Safety Pass

Applies to every package (see [`references/thread-safety.md`](references/thread-safety.md)):
- **Mutable module-, class-, and function-level state:** Lazy caches,
  memoization dicts, and global registries are the #1 source of races and
  cross-request leakage.
- **`contextvars.ContextVar`** for per-logical-thread/request state
  (asyncio-aware); `threading.local` only for genuine per-OS-thread state.
- **Copy-on-write reads:** Snapshot shared references into a local variable
  before iterating or reading so concurrent replacement cannot tear state.
- **Explicit locks:** Wrap read-modify-write sequences on shared objects in
  `threading.Lock` / `RLock` context managers.

## 4. Declare Free-Threading Support

Only declare support **after** (or alongside) verifying steps 3 and 5 (see
[`references/declaring-support.md`](references/declaring-support.md)):
- **Multi-phase init (C/C++):** `{Py_mod_gil, Py_MOD_GIL_NOT_USED}` slot
  (version-guarded for 3.12 compatibility).
- **Single-phase init (C/C++):** `PyUnstable_Module_SetGIL(mod, Py_MOD_GIL_NOT_USED)`
  under `#ifdef Py_GIL_DISABLED`.
- **Bindings:** Cython `# cython: freethreading_compatible=True` (3.1+);
  pybind11 `py::mod_gil_not_used()`; nanobind `FREE_THREADED` CMake flag; PyO3
  free-threaded by default since 0.28 (`gil_used = false` on 0.23–0.27).
- **Trove classifier:** Add `Programming Language :: Python :: Free Threading :: 3 - Stable`
  (or `2 - Beta` / `1 - Unstable`) matching verified status — **never** declare
  `3 - Stable` while known races remain unresolved.

## 5. Detect Unsafe Shared State; Fix Only Safe Local Cases

For compiled extensions, **detection is the primary deliverable** (see
[`references/thread-safety.md`](references/thread-safety.md)):
- **Safe to fix in place:** Borrowed-reference hazards (`PyList_GetItemRef`,
  `PyDict_GetItemRef`, `PyWeakref_GetRef`), single-word atomic counters/flags
  (`#ifdef Py_GIL_DISABLED`), and self-contained single-object critical sections
  (`Py_BEGIN_CRITICAL_SECTION` / `PyMutex`, never nesting locks on two objects).
- **Detect and report (do NOT silently redesign):** Shared mutable custom data
  structures, structural global-state ownership rewrites, and non-reentrant
  C/C++/Fortran dependencies. Report file:line, shared state, race cause, and
  candidate options (lock, detect-and-refuse, or document-and-quarantine).

## 6. Build Free-Threaded Wheels

Build with a `t` interpreter (`cp314t`): `cibuildwheel` 3.x builds `cp314t` by
default (set `CIBW_ENABLE=cpython-freethreading` only when also targeting
`cp313t` or on `cibuildwheel` 2.x — see
[`references/build-and-test.md`](references/build-and-test.md)). For Python
3.15+ single-wheel `abi3.abi3t` (PEP 803), pair with
[port-to-python-limited-api](../port-to-python-limited-api/SKILL.md).

## 7. Test Under Load

- Run `pytest-run-parallel` (`--parallel-threads=auto`) to expose races across
  existing tests.
- Run **ThreadSanitizer (`-fsanitize=thread`)** against a TSan-instrumented
  free-threaded CPython on both **x86 and ARM** (weakly-ordered CPUs expose
  races x86 hides).
- Add targeted multithreaded stress tests for every shared structure modified.

## 8. Verify and Declare Done

- Import prints **no** GIL-re-enable warning and `sys._is_gil_enabled()` stays `False`.
- `pytest-run-parallel` and TSan pass cleanly across supported architectures.
- Unresolved complex shared-state findings are explicitly reported to the user
  instead of prematurely declaring `3 - Stable`.

## References

- [Free-Threading Background](references/background.md)
- [Pure-Python & C-API Thread Safety Patterns](references/thread-safety.md)
- [Declaring Free-Threading Support](references/declaring-support.md)
- [Building & Load-Testing Free-Threaded Wheels](references/build-and-test.md)

---
_SPDX-License-Identifier: Apache-2.0 — Provenance: Adapted from `tiran_agent-skills/skills/port-to-free-threaded-python/SKILL.md` (Apache-2.0, Copyright Christian Heimes). FrankenPy modifications (Apache-2.0 §4(b)): condensed into FrankenPy format, relocated to `native-extensions/python-free-threaded-concurrency/`, aligned guardrails and sibling native-extension links (`../../GUARDRAILS.md`, `../port-to-python-limited-api/SKILL.md`), aligned `cibuildwheel` 3.x `cp314t` default note with `references/build-and-test.md`, added `Use when` trigger, and added security-impact callout for shared auth/tenant state races. See [../LICENSE](../LICENSE), [../../LICENSES/Apache-2.0.txt](../../LICENSES/Apache-2.0.txt), [../../NOTICE](../../NOTICE), and [../../SOURCES.md](../../SOURCES.md)._
