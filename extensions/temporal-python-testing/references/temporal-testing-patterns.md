# Temporal Python Unit, Integration, Replay, and Local Setup Patterns

## 1. Time-Skipping Workflow Tests & CI Test-Server Binary Caching

`WorkflowEnvironment.start_time_skipping()` automatically advances simulated time whenever all workflows are blocked on `asyncio.sleep()` or timers, turning 30-day reminder/billing workflows into sub-second pytest runs. Use `await workflow_env.sleep(timedelta(days=7))` to manually advance time while testing signals and queries mid-execution.

- **CI binary caching / air-gapped runners:** On first invocation, `start_time_skipping()` downloads the Temporal Java test-server binary into a temp/cache directory. In CI, persist the download cache (or preinstall the binary and pass `test_server_existing_path="/usr/local/bin/temporal-test-server"`) so test jobs stay fast and deterministic without external network flakiness.
- **Synchronous activities:** If any activity registered with `Worker(...)` is a regular synchronous `def` function (e.g., calling `psycopg` or `boto3`), pass `activity_executor=concurrent.futures.ThreadPoolExecutor(max_workers=4)` to `Worker(...)`; omitting it raises a `TypeError` at worker startup.

## 2. Error Injection & Retry Testing

Pass lightweight async fake activities decorated with `@activity.defn(name="<original_activity_name>")` (so Temporal dispatches by the real activity name rather than the fake function's `__name__`) into `Worker(..., activities=[failing_then_ok_activity])` to verify retry policies (`RetryPolicy(maximum_attempts=3)`), non-retryable `ApplicationError(..., non_retryable=True)`, and saga compensation branches deterministically without hitting live services.

## 3. Deterministic Replay Testing in CI

```python
from pathlib import Path
from temporalio.client import WorkflowHistory
from temporalio.worker import Replayer


async def test_workflow_replay_determinism() -> None:
    history_json = Path("tests/fixtures/sanitized_order_history.json").read_text(encoding="utf-8")
    replayer = Replayer(workflows=[OrderWorkflow])
    await replayer.replay_workflow(WorkflowHistory.from_json("wf-replay-1", history_json))
```

Always strip customer PII, tokens, and credentials from exported production histories before storing them in `tests/fixtures/`.

## 4. `pyproject.toml` Pytest Setup

```toml
[tool.pytest.ini_options]
asyncio_mode = "auto"
asyncio_default_fixture_loop_scope = "function"
testpaths = ["tests"]
```
