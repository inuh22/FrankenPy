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

## 1. 3-Tier Durability Ladder (Start Simple, Add Brokers Only When Needed)

Do not spin up Celery + RabbitMQ + an outbox table for a simple web app whose
background work fits inside Postgres or a single Redis instance:

| Tier | Mechanism | Use When | Do NOT Use When |
| --- | --- | --- | --- |
| **Tier 1 — Best-Effort In-Process** | FastAPI `BackgroundTasks` | Post-response housekeeping (< 5 s, loss tolerable; pass scalar IDs only, never a request DB session!) | Payments, emails, webhooks, or anything needing retry/durability |
| **Tier 2 — Standard Durable Web Jobs** | `transaction.on_commit()` + Django 6 `django.tasks` / Postgres-backed queues (`Procrastinate`) / **Arq** / **Dramatiq** | Most Django & FastAPI apps needing retries, persistence, and clean ops without heavy broker sprawl | Complex multi-step DAGs or massive multi-tenant throughput |
| **Tier 3 — Distributed Broker + Outbox** | **Celery** / **Dramatiq** + **Transactional Outbox** + lease-aware CAS + DLQ | High-throughput or financially critical systems requiring guaranteed DB-to-broker atomicity & beat scheduling | Small apps where Tier 2 suffices |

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

- **Idempotency key & lease-safe claims:** Derive a deterministic key
  (`f"invoice:{tenant_id}:{invoice_id}:send"`) and enforce a unique database
  constraint or lease-aware atomic claim
  (`UPDATE jobs SET status='running', started_at=:now, lease_until=:lease, attempt=attempt+1 WHERE id=:id AND (status IN ('queued', 'retry_scheduled') OR (status='running' AND lease_until < :now)) RETURNING *`)
  so scheduled retries and crashed workers can be safely redelivered without duplicate active execution.
- **Explicit UTC timestamps:** Always use `datetime.now(UTC)` — never
  `datetime.utcnow()`.
- **Transactional Outbox:** When a DB write must trigger a background job,
  insert an `outbox_events` row inside the **same database transaction** rather
  than enqueueing to Redis before `commit()` (prevents phantom jobs on rollback
  and lost jobs on broker blips).
- **Retries, DLQ & graceful shutdown:** Retry only transient errors with
  exponential backoff + jitter and a hard `max_retries`; route exhausted jobs to
  a dead-letter queue (DLQ) with alerting; honor `SIGTERM` (Celery 5+:
  `task_acks_late=True`, `task_reject_on_worker_lost=True`) and tune
  `broker_transport_options={"visibility_timeout": ...}` above max task runtime.

## References

- [Celery, Dramatiq & Arq Production Patterns](references/celery-dramatiq-arq.md)

---
_Provenance: Consolidated from `software-engineering-skills/python-background-jobs` (MIT; remediated `datetime.utcnow()` and added JSON-only serialization requirement) and `agent-skills-standard/system-design-integration-patterns` (MIT). See [SOURCES.md](../../../SOURCES.md)._
