# CPU and Memory Profiling Workflow

## 1. Reproducible Benchmark Harness

Before changing code, capture a reproducible baseline using `time.perf_counter()` (never wall-clock `time.time()`):

```python
import time
from collections.abc import Callable


def benchmark(fn: Callable[[], object], *, rounds: int = 5) -> list[float]:
    timings: list[float] = []
    for _ in range(rounds):
        start = time.perf_counter()
        fn()
        timings.append(time.perf_counter() - start)
    return timings
```

## 2. CPU Profiling

- **Local deterministic (`cProfile`):**
  ```bash
  python3 -m cProfile -s cumtime -o profile.prof app_bench.py
  python3 -m pstats profile.prof
  ```
- **Production sampling (`py-spy`):**
  ```bash
  py-spy record -o flamegraph.svg --pid <PID> --duration 30
  ```
  *(In hardened Docker/Kubernetes containers, attaching to a running PID requires `SYS_PTRACE` (`--cap-add=SYS_PTRACE`) or an ephemeral debug sidecar sharing the PID namespace — never grant `CAP_SYS_PTRACE` permanently to normal production web containers.)*
- **Stdlib zero-overhead sampling (Python 3.15+):**
  ```bash
  python3 -m profiling.sampling run app_bench.py
  ```
- **CPU + Native + Memory together (`scalene` 2.x):**
  ```bash
  scalene run app_bench.py
  scalene view --cli --reduced
  # (Legacy Scalene 1.x used: scalene --cli --reduced-profile app_bench.py)
  ```

## 3. Memory Profiling & Leak Hunting

- **`memray` (tracks Python + C/Rust allocations):**
  ```bash
  memray run -o capture.bin app_bench.py
  memray flamegraph capture.bin -o mem_flame.html
  memray stats capture.bin
  ```
- **`tracemalloc` (zero-dependency stdlib snapshot diff):**
  ```python
  import tracemalloc

  tracemalloc.start()
  snap1 = tracemalloc.take_snapshot()
  # ... run suspected workload ...
  snap2 = tracemalloc.take_snapshot()
  for stat in snap2.compare_to(snap1, "lineno")[:10]:
      print(stat)
  ```
