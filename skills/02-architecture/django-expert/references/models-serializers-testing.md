# Django 5.2 LTS / 6.x Models, ORM Optimization, Serializers, and Testing

## Models & Indexes

- Define composite `models.Index(fields=["tenant", "created_at"])` matching your real `WHERE` + `ORDER BY` queries.
- Reference users via `settings.AUTH_USER_MODEL` in model foreign keys and `get_user_model()` in views/tests rather than importing `django.contrib.auth.models.User` directly.
- Use `select_related()` for `ForeignKey` / `OneToOneField` and `prefetch_related()` for `ManyToManyField` / reverse FKs to prevent N+1 queries.
- Never interpolate user values into `.raw()`, `.extra()`, or `RawSQL()`.

## Serializers

- Always list explicit `fields = [...]` (never `fields = "__all__"` or `exclude` alone, which silently exposes newly added sensitive model fields).
- Mark server-owned fields (`id`, `author`, `tenant`, `is_staff`, `created_at`) as `read_only=True` and inject `author=self.request.user` in `perform_create()`.

## Security-Aware Testing (`pytest-django` and `APITestCase`)

### `pytest-django` Pattern (Recommended for Modern Projects)

Use `@pytest.mark.django_db`, `django_assert_num_queries` (to catch N+1
regressions automatically), and DRF's `APIClient` for positive and negative
authorization tests:

```python
import pytest
from django.contrib.auth import get_user_model
from rest_framework import status
from rest_framework.test import APIClient


@pytest.mark.django_db
def test_list_articles_avoids_n_plus_one_and_blocks_cross_user_delete(
    django_assert_num_queries,
) -> None:
    # Call get_user_model() inside tests (or use pytest-django's django_user_model fixture),
    # never at module import time where Django's app registry may not yet be ready.
    User = get_user_model()
    alice = User.objects.create_user(username="alice", password="correct-horse-battery-staple")
    bob = User.objects.create_user(username="bob", password="another-long-unique-passphrase")

    client = APIClient()
    client.force_authenticate(user=alice)
    created = client.post("/api/articles/", {"title": "Alice Post"}, format="json")
    assert created.status_code == status.HTTP_201_CREATED
    article_id = created.data["id"]

    # Constant query count proves select_related("author") is active.
    with django_assert_num_queries(1):
        listed = client.get("/api/articles/")
    assert listed.status_code == status.HTTP_200_OK

    # Negative BOLA test: Bob cannot delete Alice's article.
    client.force_authenticate(user=bob)
    resp = client.delete(f"/api/articles/{article_id}/")
    assert resp.status_code == status.HTTP_403_FORBIDDEN
```

### `APITestCase` Pattern (Built-in `manage.py test`)

```python
from django.contrib.auth import get_user_model
from rest_framework import status
from rest_framework.test import APITestCase

User = get_user_model()


class ArticleAuthorizationTest(APITestCase):
    def setUp(self) -> None:
        self.alice = User.objects.create_user(username="alice", password="correct-horse-battery-staple")
        self.bob = User.objects.create_user(username="bob", password="another-long-unique-passphrase")

    def test_other_user_cannot_delete_article(self) -> None:
        self.client.force_authenticate(self.alice)
        created = self.client.post("/api/articles/", {"title": "Alice Post"})
        self.assertEqual(created.status_code, status.HTTP_201_CREATED)
        article_id = created.data["id"]

        self.client.force_authenticate(self.bob)
        resp = self.client.delete(f"/api/articles/{article_id}/")
        self.assertEqual(resp.status_code, status.HTTP_403_FORBIDDEN)
```
