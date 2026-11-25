# Django 5.x Models, ORM Optimization, Serializers, and Testing

## Models & Indexes

- Define composite `models.Index(fields=["tenant", "created_at"])` matching your real `WHERE` + `ORDER BY` queries.
- Use `select_related()` for `ForeignKey` / `OneToOneField` and `prefetch_related()` for `ManyToManyField` / reverse FKs to prevent N+1 queries.
- Never interpolate user values into `.raw()`, `.extra()`, or `RawSQL()`.

## Serializers

- Always list explicit `fields = [...]` (never `fields = "__all__"` or `exclude` alone, which silently exposes newly added sensitive model fields).
- Mark server-owned fields (`id`, `author`, `tenant`, `is_staff`, `created_at`) as `read_only=True` and inject `author=self.request.user` in `perform_create()`.

## Security-Aware `APITestCase` / `pytest-django` Pattern

```python
from django.contrib.auth.models import User
from rest_framework import status
from rest_framework.test import APITestCase


class ArticleAuthorizationTest(APITestCase):
    def setUp(self) -> None:
        self.alice = User.objects.create_user("alice", password="correct-horse-battery-staple")
        self.bob = User.objects.create_user("bob", password="another-long-unique-passphrase")

    def test_other_user_cannot_delete_article(self) -> None:
        self.client.force_authenticate(self.alice)
        created = self.client.post("/api/articles/", {"title": "Alice Post"})
        self.assertEqual(created.status_code, status.HTTP_201_CREATED)
        article_id = created.data["id"]

        self.client.force_authenticate(self.bob)
        resp = self.client.delete(f"/api/articles/{article_id}/")
        self.assertEqual(resp.status_code, status.HTTP_403_FORBIDDEN)
```
