# Django Authentication, SimpleJWT, Fail-Closed API Keys, and Object Permissions

## 1. SimpleJWT Setup (With `token_blacklist` Installed)

```python
# settings.py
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
    "ALGORITHM": "EdDSA",  # or RS256/ES256; avoid shared HS256 across services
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

Always retain `IsOwnerOrReadOnly()` on `update`/`partial_update` — never overwrite `permission_classes` with `[IsAuthenticated()]` alone:

```python
from rest_framework import permissions, viewsets


class IsOwnerOrReadOnly(permissions.BasePermission):
    def has_object_permission(self, request, view, obj) -> bool:
        if request.method in permissions.SAFE_METHODS:
            return True
        return bool(request.user and request.user.is_authenticated and obj.owner_id == request.user.id)


class ProductViewSet(viewsets.ModelViewSet):
    permission_classes = [permissions.IsAuthenticatedOrReadOnly, IsOwnerOrReadOnly]

    def get_permissions(self):
        if self.action == "destroy":
            return [permissions.IsAdminUser()]
        if self.action in ("update", "partial_update"):
            return [permissions.IsAuthenticated(), IsOwnerOrReadOnly()]
        if self.action == "create":
            return [permissions.IsAuthenticated()]
        return [permissions.AllowAny()]
```

## 4. Password Registration with `validate_password` & NIST SP 800-63B-4 (SEC-07 Remediated)

```python
from django.contrib.auth import get_user_model
from django.contrib.auth.password_validation import validate_password
from rest_framework import serializers

User = get_user_model()


class RegisterSerializer(serializers.ModelSerializer):
    # NIST SP 800-63B-4: >= 15 chars for password-only accounts (>= 8 if MFA is enforced)
    password = serializers.CharField(write_only=True, min_length=15, max_length=128)
    password_confirm = serializers.CharField(write_only=True)

    class Meta:
        model = User
        fields = ["email", "username", "password", "password_confirm"]

    def validate(self, attrs: dict) -> dict:
        if attrs["password"] != attrs["password_confirm"]:
            raise serializers.ValidationError({"password_confirm": "Passwords do not match."})
        validate_password(attrs["password"])
        return attrs

    def create(self, validated_data: dict):
        validated_data.pop("password_confirm")
        return User.objects.create_user(**validated_data)
```
