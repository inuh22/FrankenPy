# Building and testing free-threaded wheels

SKILL steps 6–7. The wheel's ABI tag follows the interpreter you build against: build
with a free-threaded (`t`) interpreter and the backend emits a `cp3Xt` wheel
automatically. There is no per-backend "free-threading flag" — the work is (a) having
the support declaration from step 4 compiled in, and (b) getting a `t` interpreter into
the build matrix.

## Build backends

For all of these, build under a `t` interpreter (`uv python install 3.14t`); the tag
follows.

- **meson-python** — no special config; produces a `cp3Xt` wheel under a `t` build.
- **scikit-build-core** — same; CMake finds the `t` interpreter. (If you *also* target
  a single stable-ABI wheel, `wheel.py-api = "cp315.cp315t"` gives `abi3.abi3t` — see
  [`port-to-python-limited-api`](../../port-to-python-limited-api/reference/build-systems.md).)
- **setuptools** — same; the `bdist_wheel` tag follows the interpreter. Ensure the
  `Py_GIL_DISABLED`-guarded `Py_mod_gil` / `PyUnstable_Module_SetGIL` declaration is in
  the C.
- **maturin (PyO3)** — build with `-i python3.14t`. On **PyO3 ≥ 0.28**,
  `#[pymodule]` defaults to `gil_used = false` (explicitly opt out with
  `#[pymodule(gil_used = true)]` until thread-safety is audited); older PyO3
  required setting `gil_used = false` explicitly. abi3 and free-threading are
  independent PyO3 features.

## CI: cibuildwheel

Current `cibuildwheel` 3.x builds **`cp314t` by default** (and deprecated the
experimental `cp313t` target and its opt-in flag). On older `cibuildwheel`
releases (or if you need to select `cp314t` explicitly in a custom matrix):

```toml
# pyproject.toml
[tool.cibuildwheel]
# cibuildwheel 3.x enables cp314t by default; pin `build` explicitly if narrowing:
# build = ["cp314-*", "cp314t-*"]
# Older cibuildwheel (<3.x / cp313t) required: enable = ["cpython-freethreading"]
```

Build the same platforms you already cover; add ARM if you can (see testing).

## Testing for races

A clean single-threaded suite proves nothing about thread-safety — exercise the code
from many threads.

- **`pytest-run-parallel`** — runs your existing tests concurrently from N threads:
  ```bash
  uv run --python 3.14t pytest --parallel-threads=auto --iterations=10
  # or, quarantining known-unsafe tests: --parallel-threads=4 --skip-thread-unsafe=true
  ```
  The cheapest first pass; flaky failures under it are real races. Mark tests that are
  legitimately single-threaded (spawn their own threads, mutate a documented-unsafe
  subsystem) with `@pytest.mark.thread_unsafe`, and cap memory-heavy ones with
  `@pytest.mark.parallel_threads_limit(n)` — both are how numpy and scipy manage it.
- **ThreadSanitizer (TSan)** — the authoritative data-race detector. Build the
  extension with `-fsanitize=thread` and run the suite; it reports races even when the
  test doesn't assert on the corrupted result. **Use a TSan-instrumented CPython** (and
  instrument native deps — numpy's CI TSan-builds OpenBLAS): against a stock
  free-threaded interpreter, uninstrumented lock internals produce a flood of false
  positives. Ship a suppressions file for benign/upstream races (numpy suppresses e.g.
  the Fortran LAPACK `dlamch_` lazy-init race) rather than blocking on them.
- **Run on ARM as well as x86.** x86 is strongly ordered and hides memory-ordering
  bugs that surface on weakly-ordered ARM. If you only test one, test ARM.
- **Force the GIL off** so a missing/incorrect declaration can't mask a race:
  `PYTHON_GIL=0` (or `-X gil=0`), and assert `sys._is_gil_enabled()` is `False` at the
  top of the test session.
- Add **targeted stress tests** for each shared structure you changed in step 5. Use a
  `threading.Barrier` so every worker hits the code simultaneously (numpy's
  `run_threaded`, scipy's `_run_concurrent_barrier`), then assert an invariant.

## A release gate worth copying

numpy and scipy both fail the wheel build if importing the package re-enables the GIL —
the one check that catches a missing/uncompiled declaration in the shipped artifact:

```bash
FT="$(python -c 'import sysconfig; print(bool(sysconfig.get_config_var("Py_GIL_DISABLED")))')"
if [[ $FT == "True" ]]; then
    python -c '
import sys, mypkg
if sys._is_gil_enabled():
    raise SystemExit("Error: importing mypkg re-enabled the GIL on the free-threaded build")
'
fi
```

## Confirming the result

```bash
uv run --python 3.14t python -c "import mymod; import sys; print(sys._is_gil_enabled())"
# -> False, with NO "GIL has been enabled to load module" warning
ls dist/                       # expect *-cp314t-*.whl (and/or *-abi3.abi3t-*.whl)
```

A printed GIL-re-enable warning means the declaration (step 4) is missing or not
compiled into the wheel you built.

---
_SPDX-License-Identifier: Apache-2.0 — Source: `tiran_agent-skills/skills/port-to-free-threaded-python/reference/build-and-test.md` (Apache-2.0, Copyright Christian Heimes). FrankenPy modifications (Apache-2.0 §4(b)): relocated under `native-extensions/python-free-threaded-concurrency/`, updated relative link to `../../port-to-python-limited-api/reference/build-systems.md`, updated PyO3 0.28+ `gil_used = false` default and `cibuildwheel` 3.x `cp314t` default behavior, hardened the release gate to check `sys._is_gil_enabled()` directly, and updated provenance footer links. See [../../LICENSE](../../LICENSE), [../../../LICENSES/Apache-2.0.txt](../../../LICENSES/Apache-2.0.txt), [../../../NOTICE](../../../NOTICE), and [../../../SOURCES.md](../../../SOURCES.md)._
