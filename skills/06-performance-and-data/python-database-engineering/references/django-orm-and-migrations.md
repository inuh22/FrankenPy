# Django ORM Queries, Transactions, Locking & Zero-Downtime Migrations

For full Django viewsets, auth, and deployment settings, see
[`django-expert`](../../../02-architecture/django-expert/SKILL.md).

## 1. Preventing N+1 Queries (`select_related`, `prefetch_related`, `only`)

- Use `select_related("author", "tenant")` for single-valued `ForeignKey` /
  `OneToOneField` joins.
- Use `prefetch_related(Prefetch("items", queryset=OrderItem.objects.only("id", "sku", "qty")))`
  for `ManyToManyField` and reverse foreign keys.
- Pair queries with deterministic ordering (`order_by("-created_at", "-id")`)
  and assert query counts in tests with `django_assert_num_queries(N)`.

```python
from django.db.models import Prefetch


def list_tenant_orders(tenant_id: str, *, limit: int = 50):
    safe_limit = min(max(limit, 1), 100)
    return list(
        Order.objects.select_related("customer")
        .prefetch_related(Prefetch("items", queryset=OrderItem.objects.order_by("id")))
        .filter(tenant_id=tenant_id)
        .order_by("-created_at", "-id")[:safe_limit]
    )
```

## 2. Transactions, `select_for_update(skip_locked=True)` & `on_commit`

- Wrap multi-row state changes in `transaction.atomic()`.
- Use `select_for_update(skip_locked=True)` for concurrent job/queue claiming so
  workers never block each other on already-locked rows.
- Always defer external side effects (emails, webhooks, task enqueues) to
  `transaction.on_commit(...)` so rolled-back transactions never trigger phantom
  events:

```python
from django.db import transaction


def claim_next_pending_job(worker_id: str):
    with transaction.atomic():
        job = (
            PendingJob.objects.select_for_update(skip_locked=True)
            .filter(status="queued")
            .order_by("created_at", "id")
            .first()
        )
        if job is None:
            return None
        job.status = "running"
        job.claimed_by = worker_id
        job.save(update_fields=["status", "claimed_by"])
        transaction.on_commit(lambda: emit_job_claimed_metric(job.id))
        return job
```

## 3. Zero-Downtime PostgreSQL Migrations & Connection Health

- **Concurrent indexes:** Use `django.contrib.postgres.operations.AddIndexConcurrently`
  with `atomic = False` on the `Migration` class.
- **Persistent connections:** Set `CONN_MAX_AGE = 60` and
  `CONN_HEALTH_CHECKS = True` in `DATABASES["default"]` (or `CONN_MAX_AGE = 0`
  when routing through PgBouncer in transaction-pooling mode).
- **CI drift check:** Run `python manage.py makemigrations --check --dry-run` in
  CI so missing migrations fail before merge.
