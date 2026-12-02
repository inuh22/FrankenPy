# Celery, Dramatiq, and Arq Production Worker Patterns

## Secure Celery Configuration Baseline

```python
from datetime import UTC, datetime
from celery import Celery

celery_app = Celery("billing_worker")  # configure broker/backend with TLS (rediss:// or amqps://)
celery_app.conf.update(
    # Security: strictly disable pickle deserialization (RCE prevention)
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    event_serializer="json",
    # Reliability: ack only after task completes; re-queue if worker dies
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    task_ignore_result=True,  # avoid unbounded result-backend growth when callers do not poll results
    worker_prefetch_multiplier=1,
    broker_transport_options={"visibility_timeout": 3600},
    # Bounds: prevent runaway tasks from starving workers
    task_soft_time_limit=120,
    task_time_limit=180,
    timezone="UTC",
    enable_utc=True,
)
```

> **Redis `visibility_timeout` + `eta`/`countdown` caveat:** On Redis brokers,
> Celery's `visibility_timeout` (default `3600` s) MUST exceed the longest
> `countdown`/`eta` delay you schedule — otherwise Redis treats the waiting task
> as unacknowledged and redelivers duplicates every `visibility_timeout` seconds.
> For long-delayed jobs (> 1 hour), store a `run_at` timestamp in PostgreSQL and
> dispatch via a periodic scheduler (`beat` / cron) instead of long Redis `eta`s.

```python
def utc_now() -> datetime:
    return datetime.now(UTC)
```

## Idempotent Job State Machine

Model durable jobs with explicit transitions (`queued -> running -> retry_scheduled | succeeded | dead_lettered`) and lease-aware atomic compare-and-swap updates:

```python
from enum import StrEnum


class JobStatus(StrEnum):
    QUEUED = "queued"
    RETRY_SCHEDULED = "retry_scheduled"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    DEAD_LETTERED = "dead_lettered"
```

1. **Enqueue:** Insert job row (`status='queued'`, `idempotency_key` UNIQUE) inside the business transaction; publish task ID after commit (or via outbox poller).
2. **Claim (lease-safe for retries & crash redeliveries):** Worker executes `UPDATE jobs SET status='running', started_at=:now, lease_until=:lease, attempt=attempt+1 WHERE id=:id AND (status IN ('queued', 'retry_scheduled') OR (status='running' AND lease_until < :now)) RETURNING *`. If 0 rows returned, skip safely (actively leased or already terminal).
3. **Retry transient errors only:** Retry `TimeoutError`, `ConnectionError`, HTTP 429/503 with exponential backoff + jitter (transitioning to `status='retry_scheduled'` before re-enqueueing). Never blindly retry `ValueError`, `PermissionError`, or HTTP 400/404.
4. **Dead-letter:** After `max_retries`, mark `status='dead_lettered'`, record structured error code (redacting secrets), and alert operators with a safe replay command.

## Arq & Dramatiq Notes

- **Arq (`asyncio`):** Configure `max_jobs` (bounded concurrency), `job_timeout`, `max_tries`, and verified Redis TLS (`ssl=True` with CA & hostname verification enabled via `ssl_ca_certs` / `ssl_cert_reqs="required"` — do not disable verification). Share a single `httpx.AsyncClient` and DB pool via `on_startup` / `on_shutdown` worker context hooks.
- **Dramatiq:** Enable `AgeLimit`, `TimeLimit`, and `Retries` middleware with explicit `min_backoff`/`max_backoff`; use JSON encoder (the default) and never swap in `PickleEncoder`.
