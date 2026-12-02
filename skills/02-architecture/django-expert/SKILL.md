---
name: django-expert
description: >-
  Production Django 5.2 LTS / 6.x and Django REST Framework (DRF): built-in
  SessionAuthentication and CSRF, indexed models, N+1-free ORM queries
  (select_related/prefetch_related), transactions and zero-downtime migrations,
  hardened serializers and ViewSets with tenant queryset scoping and
  object-level authorization (IsAuthorOrReadOnly), fail-closed constant-time API
  key auth, SimpleJWT with token_blacklist, validate_password (NIST SP 800-63B-4),
  production deploy settings (check --deploy, Django 6 SECURE_CSP, django.tasks),
  and pytest-django / APITestCase testing. Use when building, securing,
  migrating, deploying, or testing Django or DRF web applications. Not for
  FastAPI or Starlette ASGI services (use fastapi-expert).
---

# Django 5.2 LTS / 6.x & Django REST Framework Expert (Hardened)

Build secure-by-default **Django 5.2 LTS** (Python 3.11–3.14; 3.14 added in
`5.2.8`) and **Django 6.0 / 6.1** (Python 3.12–3.15; 3.15 added in `6.1.3+`,
with built-in CSP and `django.tasks` support) web applications and DRF APIs.
Read [`../../../GUARDRAILS.md`](../../../GUARDRAILS.md) first.

**Boundaries:** FastAPI / Starlette ASGI services belong in
[fastapi-expert](../fastapi-expert/SKILL.md). General
Python API security (SSRF, CORS, CSP, rate limiting) lives in
[python-api-security](../../08-security/python-api-security/SKILL.md);
cross-framework AuthN/sessions/CSRF/OAuth2/NIST password policy in
[python-auth-and-access-control](../../08-security/python-auth-and-access-control/SKILL.md);
PostgreSQL RLS & SQL injection defense in
[python-database-security](../../08-security/python-database-security/SKILL.md);
database pooling and zero-downtime migrations in
[python-database-engineering](../../06-performance-and-data/python-database-engineering/SKILL.md);
and production Docker/Gunicorn/Nginx/WhiteNoise deployment in
[python-web-deployment](../../07-tooling-and-packaging/python-web-deployment/SKILL.md).

## 1. Secure-by-Default Workflow

1. **Design models, indexes & transactions** (`models.Index`,
   `select_related`/`prefetch_related`, `transaction.atomic()`,
   `transaction.on_commit()`) → generate and verify zero-downtime migrations.
2. **Define authentication & authorization FIRST** — never expose write/tenant
   routes first and "add auth later". Prefer **Django's built-in
   `SessionAuthentication` + CSRF** for browser web apps and same-origin SPAs;
   use **SimpleJWT** only for mobile, third-party, or stateless API clients.
   Configure `DEFAULT_PERMISSION_CLASSES = ["rest_framework.permissions.IsAuthenticated"]`
   in `REST_FRAMEWORK` (deny by default).
3. **Implement serializers & ViewSets** with explicit `fields` (never
   `fields = "__all__"`), read-only ownership fields, tenant-scoped
   `get_queryset()`, and object-level permissions (`IsAuthorOrReadOnly`).
4. **Verify positive AND negative security tests** (`401` unauthenticated,
   `403` cross-user BOLA update/delete, query-count bounds via
   `django_assert_num_queries` / `assertNumQueries`) and run
   `manage.py check --deploy` before release.

## 2. Hardened Minimal Working Example (SEC-05 Remediated)

```python
# permissions.py
from rest_framework import permissions


class IsAuthorOrReadOnly(permissions.BasePermission):
    """Allow safe reads; restrict writes/deletes strictly to the author."""

    def has_object_permission(self, request, view, obj) -> bool:
        if request.method in permissions.SAFE_METHODS:
            return True
        return bool(request.user and request.user.is_authenticated and obj.author_id == request.user.id)


# views.py
from rest_framework import permissions, viewsets


class ArticleViewSet(viewsets.ModelViewSet):
    """Public-read example ONLY (unauthenticated reads are explicitly intended)."""

    serializer_class = ArticleSerializer
    permission_classes = [permissions.IsAuthenticatedOrReadOnly, IsAuthorOrReadOnly]

    def get_queryset(self):
        return Article.objects.select_related("author").all()

    def perform_create(self, serializer) -> None:
        serializer.save(author=self.request.user)


class TenantOrderViewSet(viewsets.ModelViewSet):
    """Private / multi-tenant example: ALWAYS scope get_queryset()!

    DRF only calls has_object_permission() inside get_object() (detail routes).
    It NEVER runs on list(), create(), or @action(detail=False) endpoints —
    returning .all() on private models leaks every tenant's rows on list().
    """

    serializer_class = OrderSerializer
    permission_classes = [permissions.IsAuthenticated, IsAuthorOrReadOnly]

    def get_queryset(self):
        return (
            Order.objects.select_related("author")
            .filter(tenant_id=self.request.user.tenant_id)
        )

    def perform_create(self, serializer) -> None:
        serializer.save(
            author=self.request.user,
            tenant_id=self.request.user.tenant_id,
        )
```

Always pair this with negative BOLA tests (`bob` attempting `PATCH`/`DELETE` on
`alice`'s article MUST return `403 Forbidden`, and Tenant B calling `GET` on
Tenant A's private list/detail endpoints MUST see zero Tenant A records).

## 3. Critical Django Security Guardrails

- **Never use `raw()` / `.extra()` / `RawSQL()` with string formatting** — use
  ORM expressions or bound params.
- **Keep `DEBUG = False` in production**, set explicit `ALLOWED_HOSTS`, enable
  `SECURE_SSL_REDIRECT`, `SESSION_COOKIE_SECURE`, `CSRF_COOKIE_SECURE`,
  `SESSION_COOKIE_HTTPONLY`, and `SECURE_HSTS_SECONDS`.
- **Use `hmac.compare_digest()` with fail-closed non-empty checks** for API
  keys (never `api_key == settings.API_KEY`, which fails open if both are
  `None` — SEC-06).
- **Use Django `validate_password()`** and Argon2 password hasher
  (`Argon2PasswordHasher` in non-FIPS deployments; `PBKDF2PasswordHasher` in
  FIPS 140-3 deployments) aligned with NIST SP 800-63B-4 (≥ 15 chars
  password-only / ≥ 8 with MFA — SEC-07).
- **SimpleJWT blacklisting:** Always add
  `'rest_framework_simplejwt.token_blacklist'` to `INSTALLED_APPS` when
  enabling `'BLACKLIST_AFTER_ROTATION': True`.

## References

- [Django Authentication, Sessions/CSRF, SimpleJWT, API Keys & Permissions](references/authentication.md)
- [Models, ORM Optimization, Serializers & `pytest-django` Testing](references/models-serializers-testing.md)
- [Production Settings, Transactions, Zero-Downtime Migrations, Django 6 CSP & `django.tasks`](references/production-settings-and-migrations.md)

---
_Provenance: Remediated and adapted from `software-engineering-skills/plugins/python/skills/django-expert` (MIT; upstream author `Jeffallan`). FrankenPy security fixes: remediated SEC-05 BOLA in `ArticleViewSet` & `ProductViewSet.get_permissions()`, SEC-06 `HasAPIKey` `None == None` fail-open & timing leak, SEC-07 `validate_password` + NIST SP 800-63B-4, added missing `rest_framework_simplejwt.token_blacklist`, and reordered workflow to enforce auth before exposing routes. See [SOURCES.md](../../../SOURCES.md)._
