---
name: python-background-jobs
description: >-
  Designing reliable, secure Python background workers and task queues (Celery,
  Dramatiq, Arq, and FastAPI BackgroundTasks boundaries): JSON-only
  serialization (never pickle), idempotency keys, explicit job state machines,
  bounded exponential retries, dead-letter queues (DLQs), visibility timeouts,
  transactional outbox, and graceful shutdown. Use when building async job
  queues, scheduled workers, or webhook/email background processors.
---

# Python Background Jobs & Task Queues

Build durable, idempotent, security-hardened Python background workers. Read
[`../../../GUARDRAILS.md`](../../../GUARDRAILS.md) first.

**Boundaries:** In-process `asyncio` concurrency lives in
[python-async-concurrency](../python-async-concurrency/SKILL.md); Temporal
durable workflow replay testing in
[temporal-python-testing](../../../extensions/temporal-python-testing/SKILL.md);
retry/stability theory in
[python-error-handling-and-resilience](../../05-debugging-and-errors/python-error-handling-and-resilience/SKILL.md).

## 1. Choosing the Right Execution Mechanism

| Mechanism | Use When | Do NOT Use When |
|---|---|---|
| FastAPI `BackgroundTasks` | Fire-and-forget post-response housekeeping (< 5s, loss tolerable) | Payments, emails, webhooks, or anything needing retry/durability |
| **Arq** (Redis + `asyncio`) | Lightweight async Python jobs on Redis | Complex DAG workflows or strict AMQP routing |
| **Dramatiq** (Redis/RabbitMQ) | Clean, reliable synchronous/threaded Python workers | Deep Celery ecosystem dependencies |
| **Celery** (Redis/RabbitMQ) | Full-featured mature distributed task queue + beat scheduling | Small apps where Arq/Dramatiq suffices |

## 2. Mandatory Security Controls for Task Queues

- **JSON serialization ONLY — NEVER `pickle`:** Deserializing pickled task
  messages or results enables arbitrary remote code execution if the broker is
  compromised (OWASP A08:2025). Explicitly lock Celery to JSON:
  ```python
  app.conf.update(
      task_serializer="json",
      result_serializer="json",
      accept_content=["json"],
      event_serializer="json",
      timezone="UTC",
      enable_utc=True,
  )
  ```
- **Pass opaque IDs, not secrets or PII:** Never put passwords, JWTs, API keys,
  or sensitive PII in broker payloads or task arguments (brokers log and retain
  payloads). Pass `tenant_id` and `job_id`, then load fresh records from the
  database inside the worker.
- **Re-verify authorization at execution time:** Check that the tenant/actor is
  still active and authorized when the deferred job executes (handles revoked
  accounts between enqueue and execution).
- **Use TLS + ACLs for Redis/RabbitMQ** (see
  [python-database-security](../../08-security/python-database-security/SKILL.md)).

## 3. Idempotency, State Machines & Transactional Outbox

At-least-once delivery means **every job will eventually run twice**.

- **Idempotency key:** Derive a deterministic key (`f"invoice:{tenant_id}:{invoice_id}:send"`)
  and enforce a unique database constraint or atomic state transition
  (`UPDATE jobs SET status='running' WHERE id=:id AND status='queued'`).
- **Explicit UTC timestamps:** Always use `datetime.now(UTC)` — never
  `datetime.utcnow()`.
- **Transactional Outbox:** When a DB write must trigger a background job,
  insert an `outbox_events` row inside the **same database transaction** rather
  than enqueueing to Redis before `commit()` (prevents phantom jobs on rollback
  and lost jobs on broker blips).
- **Retries, DLQ & graceful shutdown:** Retry only transient errors with
  exponential backoff + jitter and a hard `max_retries`; route exhausted jobs to
  a dead-letter queue (DLQ) with alerting; honor `SIGTERM` (`acks_late=True`,
  `reject_on_worker_lost=True`) and tune `visibility_timeout` above max task
  runtime.

## References

- [Celery, Dramatiq & Arq Production Patterns](references/celery-dramatiq-arq.md)

---
_Provenance: Consolidated from `software-engineering-skills/python-background-jobs` (MIT; remediated `datetime.utcnow()` and added JSON-only serialization requirement) and `agent-skills-standard/system-design-integration-patterns` (MIT). See [SOURCES.md](../../../SOURCES.md)._
