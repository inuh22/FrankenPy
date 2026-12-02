# Pydantic Settings v2, `SecretStr`, and Lazy Configuration

## Secure Configuration Module Pattern

Never call `Settings()` at module import time (breaks unit tests and leaks missing-env crashes before CLI/bootstrap runs) and never store secrets in plain `str` fields (leaks in tracebacks, `repr()`, and debug logs).

```python
from functools import lru_cache
from pathlib import Path
from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

_APP_SECRETS_DIR = Path("/run/secrets/myapp")


class AppSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="APP_",
        env_file=None,  # load .env only in explicit local dev entrypoint, never baked into prod images
        env_file_encoding="utf-8",
        secrets_dir=_APP_SECRETS_DIR if _APP_SECRETS_DIR.is_dir() else None,
        extra="forbid",  # safe with an app-dedicated secrets_dir; use extra="ignore" for shared /run/secrets
        frozen=True,
    )

    environment: str = Field(default="production", pattern=r"^(development|staging|production)$")
    database_url: SecretStr
    jwt_signing_key: SecretStr
    api_timeout_seconds: float = Field(default=5.0, ge=0.5, le=60.0)

@lru_cache(maxsize=1)
def get_settings() -> AppSettings:
    return AppSettings()
```

## Key Safeguards

1. **Unwrap only at the sink:** Call `.get_secret_value()` right where the SDK/driver requires a raw string; never pass unwrapped strings into structured loggers, exception messages, or serialized API responses.
2. **File-mounted secrets (`secrets_dir`):** Prefer Docker/Kubernetes mounted tmpfs secret files over plain environment variables when possible, because environment variables are visible via `/proc/<pid>/environ` and crash dumps. Mount an app-dedicated subdirectory (`/run/secrets/myapp/<env_prefix><field_name>`, e.g., `app_database_url` when `env_prefix="APP_"`) when using `extra="forbid"`; if pointing at a shared `/run/secrets` directory that contains unrelated files or Kubernetes metadata symlinks, switch to `extra="ignore"` or customize `SecretsSettingsSource` so startup does not fail with `ValidationError`.
3. **Never ship `.env` in builds or containers:** Add `.env`, `.env.*` (except `.env.example` with dummy placeholders) to `.gitignore` and `.dockerignore`.
4. **Testing with `get_settings()`:** Override via FastAPI `app.dependency_overrides[get_settings]` or call `get_settings.cache_clear()` in test fixtures rather than mutating globals.
5. **Strict validation:** Pair `extra="forbid"` (with an app-dedicated `secrets_dir`) and explicit bounds (`ge=`, `le=`, `pattern=`) so misconfigured secrets or typos fail fast at startup instead of silently falling back to insecure defaults.

## Framework Wiring: FastAPI `lifespan` & Django `SECRET_KEY_FALLBACKS`

- **FastAPI startup fail-fast:** Call `settings = get_settings()` inside your
  `@asynccontextmanager lifespan(app)` so missing/malformed secrets abort boot
  immediately without breaking `pytest` import collection.
- **Django zero-downtime key rotation (`SECRET_KEY_FALLBACKS`):** Never rotate
  Django's `SECRET_KEY` in a single hard cutover (it immediately invalidates
  all active sessions, CSRF cookies, and password-reset tokens). Prepend the
  new key as `SECRET_KEY` and keep the previous key in `SECRET_KEY_FALLBACKS`
  until existing tokens expire:

```python
# Django settings/production.py
import os

SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]
SECRET_KEY_FALLBACKS = [
    key.strip()
    for key in os.environ.get("DJANGO_SECRET_KEY_FALLBACKS", "").split(",")
    if key.strip()
]
```
