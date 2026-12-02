# Django Authentication, Sessions/CSRF, SimpleJWT, API Keys, and Object Permissions

## 0. Django Built-in Session Authentication + CSRF (Default for Browser Web Apps)

For server-rendered Django apps, HTMX apps, and same-origin SPAs, **prefer
Django's built-in `SessionAuthentication` + `CsrfViewMiddleware`** over JWTs.
Server-side sessions support instant revocation on logout/password reset, never
expose bearer tokens to `localStorage` XSS, and work seamlessly with Django
Admin:

```python
# settings.py — Browser / same-origin SPA default (Session + CSRF)
REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": [
        "rest_framework.authentication.SessionAuthentication",
    ],
    "DEFAULT_PERMISSION_CLASSES": [
        "rest_framework.permissions.IsAuthenticated",  # deny by default
    ],
}

SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_AGE = 1209600  # 14 days (shorten for sensitive apps)

CSRF_COOKIE_SECURE = True
CSRF_COOKIE_SAMESITE = "Lax"
CSRF_TRUSTED_ORIGINS = ["https://app.example.com"]  # scheme + host required
```

> Use **SimpleJWT** (§1 below) only when serving native mobile apps, third-party
> API consumers, or cross-domain stateless clients that cannot rely on
> first-party cookies.

## 1. SimpleJWT Setup (Stateless / Mobile APIs, With `token_blacklist`)

```python
# settings.py
import os
from datetime import timedelta

INSTALLED_APPS = [
    # ...
    "rest_framework",
    "rest_framework_simplejwt",
    "rest_framework_simplejwt.token_blacklist",  # REQUIRED when BLACKLIST_AFTER_ROTATION=True
]

REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": [
        "rest_framework_simplejwt.authentication.JWTAuthentication",
    ],
    "DEFAULT_PERMISSION_CLASSES": [
        "rest_framework.permissions.IsAuthenticated",  # deny by default
    ],
}

SIMPLE_JWT = {
    "ACCESS_TOKEN_LIFETIME": timedelta(minutes=15),
    "REFRESH_TOKEN_LIFETIME": timedelta(days=7),
    "ROTATE_REFRESH_TOKENS": True,
    "BLACKLIST_AFTER_ROTATION": True,
    # Asymmetric algorithms (EdDSA/RS256/ES256) require PyJWT[crypto] (`cryptography`)
    # and an explicit PEM key pair (never fall back to Django's string SECRET_KEY).
    "ALGORITHM": "EdDSA",
    "SIGNING_KEY": os.environ["JWT_ED25519_PRIVATE_KEY_PEM"],
    "VERIFYING_KEY": os.environ["JWT_ED25519_PUBLIC_KEY_PEM"],
    "ISSUER": os.environ["JWT_ISSUER"],
    "AUDIENCE": os.environ["JWT_AUDIENCE"],
    "AUTH_HEADER_TYPES": ("Bearer",),
}
```

## 2. Fail-Closed Constant-Time API Key Permission (SEC-06 Remediated)

Never compare `api_key == settings.API_KEY` (timing leak + `None == None` fail-open bypass!). Fail closed if either value is unset or empty, and compare with `hmac.compare_digest()`:

```python
import hmac
from django.conf import settings
from rest_framework import permissions


class HasAPIKey(permissions.BasePermission):
    def has_permission(self, request, view) -> bool:
        expected = getattr(settings, "API_KEY", None)
        provided = request.headers.get("X-API-Key")
        if not expected or not provided:
            return False
        return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))
```

## 3. Object-Level Permissions in `get_permissions()` (SEC-05 Remediated)

Always retain `IsOwnerOrReadOnly()` on `update`/`partial_update` — never overwrite `permission_classes` with `[IsAuthenticated()]` alone.

> **Critical DRF Scoping Rule:** DRF invokes `has_object_permission()` **only** inside `get_object()` (detail views such as `retrieve`, `update`, `partial_update`, `destroy`, and `@action(detail=True)`). It **never** runs on `list()`, `create()`, or `@action(detail=False)` endpoints! For private or multi-tenant models, you MUST filter `get_queryset()` by `self.request.user` / `tenant_id` (and enforce explicit view-level `has_permission()` checks on `create()` and `detail=False` actions).

```python
from rest_framework import permissions, viewsets


class IsOwnerOrReadOnly(permissions.BasePermission):
    def has_object_permission(self, request, view, obj) -> bool:
        if request.method in permissions.SAFE_METHODS:
            return True
        return bool(request.user and request.user.is_authenticated and obj.owner_id == request.user.id)


class ProductViewSet(viewsets.ModelViewSet):
    """Public-catalog ViewSet (read-only list/retrieve are intentionally public).

    For private or multi-tenant models, DO NOT allow AllowAny and ALWAYS filter
    get_queryset() by tenant_id / owner so list() and detail=False actions
    cannot leak cross-tenant objects.
    """

    # `get_permissions()` overrides class-level `permission_classes` for every action.
    def get_permissions(self):
        if self.action == "destroy":
            return [permissions.IsAdminUser()]
        if self.action in ("list", "retrieve"):
            # Explicitly opt in only the read-only public catalog actions;
            # every other action requires authentication (`IsAuthenticated()`),
            # and every detail action calling `get_object()` (`update`, `partial_update`,
            # `@action(detail=True)`) additionally enforces `IsOwnerOrReadOnly()`.
            # Note: `create` and `@action(detail=False)` do NOT invoke `has_object_permission()`
            # — enforce ownership/tenant scope in `get_queryset()`, `perform_create()`,
            # or a dedicated `has_permission()` class.
            return [permissions.AllowAny()]
        return [permissions.IsAuthenticated(), IsOwnerOrReadOnly()]
```

## 4. Password Registration with `validate_password` & NIST SP 800-63B-4 (SEC-07 Remediated)

```python
from django.contrib.auth import get_user_model
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError as DjangoValidationError
from rest_framework import serializers

User = get_user_model()


class RegisterSerializer(serializers.ModelSerializer):
    # NIST SP 800-63B-4: >= 15 chars for password-only accounts (>= 8 if MFA is enforced);
    # keep this aligned with AUTH_PASSWORD_VALIDATORS (`MinimumLengthValidator`), and
    # disable DRF's default trim_whitespace so spaces in passphrases are preserved.
    password = serializers.CharField(
        write_only=True, min_length=15, max_length=128, trim_whitespace=False
    )
    password_confirm = serializers.CharField(write_only=True, trim_whitespace=False)

    class Meta:
        model = User
        # Adapt to your custom User model: email-only models (`USERNAME_FIELD = "email"`)
        # should omit `"username"` and include `[User.USERNAME_FIELD, "password", "password_confirm"]`.
        fields = ["email", "username", "password", "password_confirm"]

    def validate(self, attrs: dict) -> dict:
        if attrs["password"] != attrs["password_confirm"]:
            raise serializers.ValidationError({"password_confirm": "Passwords do not match."})
        # Build candidate user dynamically from User.USERNAME_FIELD + email so custom
        # email-only User models do not fail with TypeError on an absent `username` field.
        candidate_fields = {
            k: attrs[k]
            for k in (User.USERNAME_FIELD, "email")
            if k in attrs
        }
        candidate_user = User(**candidate_fields)
        try:
            validate_password(attrs["password"], user=candidate_user)
        except DjangoValidationError as exc:
            raise serializers.ValidationError({"password": list(exc.messages)}) from exc
        return attrs

    def create(self, validated_data: dict):
        validated_data.pop("password_confirm")
        return User.objects.create_user(**validated_data)
```
