# Web API & Database Integration Testing (FastAPI, SQLAlchemy 2.x & `pytest-django`)

See also [`fastapi-expert`](../../../02-architecture/fastapi-expert/SKILL.md) and
[`django-expert`](../../../02-architecture/django-expert/SKILL.md).

## 1. FastAPI `TestClient` & Async `httpx.AsyncClient(ASGITransport)`

- **Sync tests:** Always use `with TestClient(app) as client:` so FastAPI's
  `lifespan` runs startup and teardown cleanly.
- **Async tests:** Use `httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")`
  inside `async with app.router.lifespan_context(app):`.
- **Always clear `app.dependency_overrides` in `finally:`** so auth or DB fakes
  never leak into later tests:

```python
from collections.abc import AsyncIterator, Iterator

import httpx
import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def client(db_session) -> Iterator[TestClient]:
    app.dependency_overrides[get_db] = lambda: db_session
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.clear()


@pytest.fixture
async def async_client(async_db_session) -> AsyncIterator[httpx.AsyncClient]:
    app.dependency_overrides[get_db] = lambda: async_db_session
    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
                yield ac
    finally:
        app.dependency_overrides.clear()
```

## 2. SQLAlchemy 2.x Per-Test Transactional Rollback (`create_savepoint`)

Wrap each test in an outer DB transaction and set
`join_transaction_mode="create_savepoint"` so code under test can freely call
`session.commit()` and `session.rollback()` while the entire test rolls back
cleanly at teardown against real PostgreSQL:

```python
from collections.abc import Iterator

import pytest
from sqlalchemy import Engine
from sqlalchemy.orm import Session


@pytest.fixture
def db_session(postgres_engine: Engine) -> Iterator[Session]:
    connection = postgres_engine.connect()
    outer_tx = connection.begin()
    session = Session(
        bind=connection,
        join_transaction_mode="create_savepoint",
        expire_on_commit=False,
    )
    try:
        yield session
    finally:
        session.close()
        outer_tx.rollback()
        connection.close()
```

## 3. Django `TestCase` & `pytest-django` Integration Pattern

Use `@pytest.mark.django_db` (transactional rollback per test; pass
`transaction=True` only when testing `transaction.on_commit()` callbacks or
concurrent threads), DRF's `APIClient`, and `django_assert_num_queries` to lock
down both authorization and N+1 regressions:

```python
import pytest
from rest_framework import status
from rest_framework.test import APIClient


@pytest.mark.django_db
def test_private_orders_scoped_to_tenant_and_bounded_queries(
    django_user_model,
    django_assert_num_queries,
) -> None:
    # Prefer pytest-django's django_user_model fixture (avoids module-import get_user_model()).
    alice = django_user_model.objects.create_user(
        username="alice", password="correct-horse-battery-staple"
    )
    client = APIClient()
    client.force_authenticate(user=alice)

    with django_assert_num_queries(1):
        resp = client.get("/api/v1/orders/")
    assert resp.status_code == status.HTTP_200_OK
```
