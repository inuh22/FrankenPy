# Celery, Dramatiq, and Arq Production Worker Patterns

## Secure Celery Configuration Baseline

```python
from datetime import UTC, datetime
from celery import Celery

celery_app = Celery("billing_worker")
celery_app.conf.update(
    # Security: strictly disable pickle deserialization (RCE prevention)
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    # Reliability: ack only after task completes; re-queue if worker dies
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    worker_prefetch_multiplier=1,
    # Bounds: prevent runaway tasks from starving workers
    task_soft_time_limit=120,
    task_time_limit=180,
    timezone="UTC",
    enable_utc=True,
)


def utc_now() -> datetime:
    return datetime.now(UTC)
```

## Idempotent Job State Machine

Model durable jobs with explicit transitions (`queued -> running -> succeeded | failed_permanent`) and atomic compare-and-swap updates:

```python
from enum import StrEnum


class JobStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    DEAD_LETTERED = "dead_lettered"
```

1. **Enqueue:** Insert job row (`status='queued'`, `idempotency_key` UNIQUE) inside the business transaction; publish task ID after commit (or via outbox poller).
2. **Claim:** Worker executes `UPDATE jobs SET status='running', started_at=:now WHERE id=:id AND status='queued' RETURNING *`. If 0 rows returned, skip safely (already claimed or completed).
3. **Retry transient errors only:** Retry `TimeoutError`, `ConnectionError`, HTTP 429/503 with exponential backoff + jitter. Never blindly retry `ValueError`, `PermissionError`, or HTTP 400/404.
4. **Dead-letter:** After `max_retries`, mark `status='dead_lettered'`, record structured error code (redacting secrets), and alert operators with a safe replay command.

## Arq & Dramatiq Notes

- **Arq (`asyncio`):** Configure `max_jobs` (bounded concurrency), `job_timeout`, `max_tries`, and Redis TLS (`ssl=True`). Share a single `httpx.AsyncClient` and DB pool via `on_startup` / `on_shutdown` worker context hooks.
- **Dramatiq:** Enable `AgeLimit`, `TimeLimit`, and `Retries` middleware with explicit `min_backoff`/`max_backoff`; use JSON encoder (the default) and never swap in `PickleEncoder`.
