# Pydantic Settings v2, `SecretStr`, and Lazy Configuration

## Secure Configuration Module Pattern

Never call `Settings()` at module import time (breaks unit tests and leaks missing-env crashes before CLI/bootstrap runs) and never store secrets in plain `str` fields (leaks in tracebacks, `repr()`, and debug logs).

```python
from functools import lru_cache
from pathlib import Path
from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

class AppSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="APP_",
        env_file=None,  # load .env only in explicit local dev entrypoint, never baked into prod images
        secrets_dir="/run/secrets" if Path("/run/secrets").is_dir() else None,
        extra="forbid",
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
2. **File-mounted secrets (`secrets_dir`):** Prefer Docker/Kubernetes mounted tmpfs secret files (`/run/secrets/<field_name>`) over plain environment variables when possible, because environment variables are visible via `/proc/<pid>/environ` and crash dumps.
3. **Never ship `.env` in builds or containers:** Add `.env`, `.env.*` (except `.env.example` with dummy placeholders) to `.gitignore` and `.dockerignore`.
4. **Testing with `get_settings()`:** Override via FastAPI `app.dependency_overrides[get_settings]` or call `get_settings.cache_clear()` in test fixtures rather than mutating globals.
5. **Strict validation:** Use `extra="forbid"` and explicit bounds (`ge=`, `le=`, `pattern=`) so misconfigured secrets or typos fail fast at startup instead of silently falling back to insecure defaults.
