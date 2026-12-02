# Django 5.2 LTS / 6.x Production Settings, Transactions, Migrations & DRF Controls

## 1. Transactions, Row Locking & `transaction.on_commit()`

Never fire side effects (emails, webhooks, Celery/background jobs) inside an
open transaction — if the transaction rolls back, the external side effect still
executes. Wrap multi-step state transitions in `transaction.atomic()`, lock
contended rows with `select_for_update()`, use `F()` for atomic counter updates,
and defer side effects via `transaction.on_commit()`:

```python
from django.db import transaction
from django.db.models import F


def reserve_inventory(order_id: int, product_id: int, qty: int) -> None:
    if qty <= 0:
        raise ValueError("qty must be a positive integer")
    with transaction.atomic():
        product = Product.objects.select_for_update().get(pk=product_id)
        if product.stock < qty:
            raise ValueError("Insufficient stock")
        Product.objects.filter(pk=product_id).update(stock=F("stock") - qty)
        Order.objects.filter(pk=order_id).update(status="reserved")
        # Enqueue external notification ONLY after the DB commit succeeds.
        transaction.on_commit(lambda: send_reservation_email.enqueue(order_id))
```

## 2. Zero-Downtime Migrations (PostgreSQL)

- **Never edit an already-applied migration** in shared environments; create a
  forward migration instead.
- **Expand-contract for destructive changes:** Add nullable columns or new
  tables first, backfill, deploy code reading/writing the new column, and drop
  the old column in a later release.
- **Non-blocking indexes:** On busy PostgreSQL tables, use
  `AddIndexConcurrently` (from `django.contrib.postgres.operations`) with
  `atomic = False` so writes are not blocked during index creation:

```python
from django.contrib.postgres.operations import AddIndexConcurrently
from django.db import migrations, models


class Migration(migrations.Migration):
    atomic = False  # REQUIRED by PostgreSQL CREATE INDEX CONCURRENTLY

    dependencies = [
        ("orders", "0012_order_tenant_id"),
    ]

    operations = [
        AddIndexConcurrently(
            model_name="order",
            index=models.Index(
                fields=["tenant_id", "-created_at"],
                name="orders_tenant_created_idx",
            ),
        ),
    ]
```

## 3. Production Deployment Settings & `manage.py check --deploy`

Run `python manage.py check --deploy --fail-level WARNING` in CI before every
production release. Behind a trusted TLS-terminating reverse proxy (Nginx, ALB,
Cloudflare):

```python
# settings/production.py
import os

DEBUG = False
ALLOWED_HOSTS = os.environ["DJANGO_ALLOWED_HOSTS"].split(",")

# Only enable when behind a trusted reverse proxy that strips/sets X-Forwarded-Proto.
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
SECURE_SSL_REDIRECT = True
SECURE_HSTS_SECONDS = 31536000  # 1 year (ramp up from 3600 on initial rollout)
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_CONTENT_TYPE_NOSNIFF = True

SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SECURE = True
CSRF_TRUSTED_ORIGINS = os.environ["DJANGO_CSRF_TRUSTED_ORIGINS"].split(",")

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": os.environ["PGDATABASE"],
        "USER": os.environ["PGUSER"],
        "PASSWORD": os.environ["PGPASSWORD"],
        "HOST": os.environ["PGHOST"],
        "PORT": os.environ.get("PGPORT", "5432"),
        # Persistent connections with liveness check (set CONN_MAX_AGE=0 behind PgBouncer transaction pooling).
        "CONN_MAX_AGE": 60,
        "CONN_HEALTH_CHECKS": True,
        # Production TLS verification (local dev Docker Postgres typically overrides via DATABASE_URL).
        "OPTIONS": {
            "sslmode": "verify-full",
            "sslrootcert": os.environ.get("PGSSLROOTCERT", "system"),
        },
    }
}
```

## 4. Django 6.0+ Built-in Content Security Policy (`SECURE_CSP`)

Django 6.0+ ships `ContentSecurityPolicyMiddleware` natively (on Django 5.2 LTS,
use `django-csp`). Prefer nonce-based CSP for HTML templates (`{{ csp_nonce }}`
via `django.template.context_processors.csp`):

```python
# settings.py (Django 6.0+)
from django.utils.csp import CSP

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.middleware.csp.ContentSecurityPolicyMiddleware",
    # ...
]

SECURE_CSP = {
    "default-src": [CSP.SELF],
    "script-src": [CSP.SELF, CSP.NONCE],
    "style-src": [CSP.SELF, CSP.NONCE],
    "img-src": [CSP.SELF, "data:"],
    "object-src": [CSP.NONE],
    "base-uri": [CSP.NONE],
    "frame-ancestors": [CSP.NONE],
}
```

## 5. Django 6.0+ Native `django.tasks`

Django 6.0 introduces `django.tasks` (`@task` decorator and `.enqueue(...)`).
Django's built-in backends (`ImmediateBackend`, `DummyBackend`) are for local
dev/tests only — in production, configure a durable worker backend (e.g.,
`django-tasks` database backend or broker-backed worker) and always trigger
`.enqueue()` inside `transaction.on_commit(...)`:

```python
from django.db import transaction
from django.tasks import task


@task
def send_order_confirmation(order_id: int) -> None:
    order = Order.objects.get(pk=order_id)
    # ... send email using an idempotent provider key ...


def enqueue_confirmation_after_commit(order_id: int) -> None:
    transaction.on_commit(lambda: send_order_confirmation.enqueue(order_id=order_id))
```

## 6. DRF Pagination & Throttling Defaults

Never ship unbounded list endpoints or unthrottled auth endpoints in DRF:

```python
REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": [
        "rest_framework.authentication.SessionAuthentication",
    ],
    "DEFAULT_PERMISSION_CLASSES": [
        "rest_framework.permissions.IsAuthenticated",
    ],
    "DEFAULT_PAGINATION_CLASS": "rest_framework.pagination.CursorPagination",
    "PAGE_SIZE": 25,
    # Match your exact trusted reverse-proxy hop count (0 if exposed directly, 1 behind Nginx, 2 behind CDN+Nginx).
    # Leaving NUM_PROXIES unset allows clients to bypass throttling by spoofing X-Forwarded-For.
    "NUM_PROXIES": 1,
    "DEFAULT_THROTTLE_CLASSES": [
        "rest_framework.throttling.AnonRateThrottle",
        "rest_framework.throttling.UserRateThrottle",
        "rest_framework.throttling.ScopedRateThrottle",
    ],
    "DEFAULT_THROTTLE_RATES": {
        "anon": "60/minute",
        "user": "600/minute",
        "auth_login": "10/minute",
    },
}
```
