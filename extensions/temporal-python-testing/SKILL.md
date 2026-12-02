---
name: temporal-python-testing
description: >-
  Optional specialized extension for testing Temporal Python workflows with
  pytest, WorkflowEnvironment.start_time_skipping(), ActivityEnvironment,
  activity mocking, and deterministic history replay validation. Use when
  implementing Temporal workflow tests or debugging determinism failures.
---

# Temporal Python Testing Strategies (3.11+)

Test Temporal Python workflows deterministically using time-skipping,
activity isolation, and production-history replay validation. Read
[`../../GUARDRAILS.md`](../../GUARDRAILS.md) first.

**Boundaries:** General `pytest` and TDD rules live in
[python-pytest-and-tdd](../../skills/04-testing/python-pytest-and-tdd/SKILL.md);
general Celery/Dramatiq/Arq queues in
[python-background-jobs](../../skills/03-async/python-background-jobs/SKILL.md).

## 1. Three-Tier Temporal Testing Strategy

1. **Unit tests:** `WorkflowEnvironment.start_time_skipping()` collapses
   day/month timers into milliseconds; `ActivityEnvironment()` tests activities
   directly with heartbeats and cancellation.
2. **Integration tests:** Run an in-process `Worker` with mocked/fake
   activities to test signals, queries, retries, and compensation paths.
3. **Replay tests (mandatory before deploy):** Run `Replayer` against sanitized
   production workflow event histories in CI to catch non-determinism
   regressions before workers roll out.

## 2. Modern Python 3.11+ Quick Start

Configure `asyncio_mode = "auto"` in `pyproject.toml` (`[tool.pytest.ini_options]`)
so async fixtures and tests work cleanly without repetitive decorators:

```python
from collections.abc import AsyncIterator
import pytest
from temporalio import activity
from temporalio.testing import ActivityEnvironment, WorkflowEnvironment
from temporalio.worker import Worker


@pytest.fixture
async def workflow_env() -> AsyncIterator[WorkflowEnvironment]:
    env = await WorkflowEnvironment.start_time_skipping()
    try:
        yield env
    finally:
        await env.shutdown()


@activity.defn(name="charge_card")
async def fake_charge_activity(order_id: str) -> str:
    return f"charged:{order_id}"


async def test_workflow_with_mocked_activity(workflow_env: WorkflowEnvironment) -> None:
    async with Worker(
        workflow_env.client,
        task_queue="test-queue",
        workflows=[OrderWorkflow],
        activities=[fake_charge_activity],
    ):
        result = await workflow_env.client.execute_workflow(
            OrderWorkflow.run,
            "order-123",
            id="wf-order-123",
            task_queue="test-queue",
        )
        assert result == "completed"


async def test_activity_isolated() -> None:
    env = ActivityEnvironment()
    result = await env.run(charge_activity, "order-123")
    assert result.ok
```

## 3. Security & Determinism Guardrails

- **Sanitize replay histories:** Strip PII, bearer tokens, and secrets before
  committing workflow history JSON fixtures for CI replay tests.
- **No non-deterministic stdlib calls in workflows:** Never call
  `datetime.now()`, `random`, `uuid.uuid4()`, or direct network/disk I/O inside
  `@workflow.defn` code — use `workflow.now()`, `workflow.uuid4()`, and
  activities.
- **Sync activities & CI test-server caching:** When testing synchronous
  (`def`) activities in an in-process `Worker`, pass
  `activity_executor=ThreadPoolExecutor(...)` (Temporal requires an executor for
  non-`async def` activities). Note that `WorkflowEnvironment.start_time_skipping()`
  downloads an ephemeral Temporal test-server binary on first run unless
  preinstalled or cached (`test_server_existing_path` / `dev_server_download_version`)
  — cache the binary or run in a CI image that pre-bundles it for air-gapped runners.
- **Target ≥ 80% branch coverage** across workflows and activities using
  [python-test-infrastructure](../../skills/04-testing/python-test-infrastructure/SKILL.md).

## References

- [Unit, Integration, Replay & Local Setup Guide](references/temporal-testing-patterns.md)

---
_Provenance: Adapted and modernized to Python 3.11+ from `software-engineering-skills/plugins/python/skills/temporal-python-testing` (MIT). See [SOURCES.md](../../SOURCES.md)._
