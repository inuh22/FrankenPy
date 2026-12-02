# Python Debugging Tools, Competing Hypotheses, and Boundary Tracing

## 1. Competing-Hypotheses Worksheet (For Non-Obvious Bugs)

Before touching code on a tricky failure, write down 2–3 distinct hypotheses and one fast falsifying test for each:

| Hypothesis | Prediction if True | Fast Falsification Check |
|---|---|---|
| A. Connection pool exhausted | Pending threads stuck inside `pool.connect()` | Trigger `faulthandler` dump (`kill -USR1 <pid>`) |
| B. Event loop blocked by sync call | `PYTHONASYNCIODEBUG=1` logs slow callback > 100 ms | Run staging repro with `PYTHONASYNCIODEBUG=1` |
| C. Pre-fork DB pool shared across Gunicorn workers | Intermittent `SSL error` / `server closed connection` right after boot | Check Gunicorn `preload_app` and dispose/init pools in `post_fork` |
| D. Recent commit regressed query | Passes on previous tag, fails on `HEAD` | `git bisect run pytest tests/test_repro.py` |

## 2. Essential Python Built-in Debuggers

- **`faulthandler` (deadlocks & C-extension segfaults):**
  ```python
  import faulthandler
  import signal

  faulthandler.enable()
  if hasattr(signal, "SIGUSR1"):  # POSIX-only; avoid AttributeError on Windows
      faulthandler.register(signal.SIGUSR1, all_threads=True)
  ```
- **`pdb` / `pytest --pdb`:** Inspect locals (`p expr`), stack (`w`, `u`, `d`), and exact exception chains (`p __exception__`). Remove any temporary `breakpoint()` before commit.
- **`tracemalloc` (quick allocation diff):** Compare two snapshots (`snap2.compare_to(snap1, "lineno")`) when investigating unexpected memory growth; escalate deep profiling to [python-performance-engineering](../../../06-performance-and-data/python-performance-engineering/SKILL.md).

## 3. Safe Boundary Instrumentation

When tracing failures across CLI → API → worker → DB layers:
- Log opaque correlation IDs, payload shapes/lengths, and boolean **presence** of config variables — **never** print secret values, tokens, cookies, or PII.
- Stop after **two unsuccessful fixes** ("Stop on Fix #2" rule): step back and verify whether the bug reflects a broken invariant or wrong architectural assumption rather than another local patch.
