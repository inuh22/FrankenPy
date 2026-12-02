# Hardened `uv` Web Dockerfiles, App Servers & Nginx Reverse Proxy

## 1. `.dockerignore` Baseline

Create `.dockerignore` at the repository root before writing any `Dockerfile`:

```gitignore
.git
.gitignore
.venv
.env
.env.*
__pycache__
*.pyc
.pytest_cache
.mypy_cache
.ruff_cache
tests/
docs/
media/
```

## 2. Multi-Stage `uv` Web Dockerfile (Non-Root, `package = false` & `--no-editable`)

### Pattern A: Deployed Web App (`[tool.uv] package = false`)

```dockerfile
# syntax=docker/dockerfile:1
# In production, pin base images by verified digest (e.g., FROM python:3.13-slim-bookworm@sha256:<digest>).
FROM ghcr.io/astral-sh/uv:0.13.10-python3.13-bookworm-slim AS builder

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

WORKDIR /app

# Install third-party dependencies first for optimal Docker layer caching.
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-dev --no-install-project

COPY app ./app

FROM python:3.13-slim-bookworm AS runtime

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATH="/app/.venv/bin:$PATH"

RUN groupadd --system appuser && useradd --system --gid appuser --no-create-home appuser
WORKDIR /app

# Keep application code and .venv owned by root:root (read-only to appuser) to block in-container code tampering.
COPY --from=builder /app/.venv /app/.venv
COPY --from=builder /app/app /app/app

USER appuser
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=3s --start-period=15s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2)"]

# Exec form ensures PID 1 receives SIGTERM directly for graceful shutdown.
# Restrict --forwarded-allow-ips to your reverse proxy CIDR (or set FORWARDED_ALLOW_IPS env var); never '*'.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "127.0.0.1,172.16.0.0/12"]
```

### Pattern B: Packaged Web App (`uv sync --locked --no-dev --no-editable`)

When your web application is installed as a package (with `[build-system]` in
`pyproject.toml`), run `uv sync --locked --no-dev --no-editable` in the builder
stage so `/app/.venv` contains the built package cleanly without editable source
path hooks.

> **Shell entrypoint warning:** If you use an `entrypoint.sh`, end it with
> `exec "$@"` so signals (`SIGTERM`/`SIGINT`) forward to Gunicorn/Uvicorn
> instead of being swallowed by PID-1 `/bin/sh` (see `bash-defensive-patterns`).

## 3. Application Server Recipes (Gunicorn, Uvicorn, `uvicorn-worker`, Granian)

- **Django (sync WSGI) with Gunicorn:**
  ```bash
  gunicorn config.wsgi:application \
    --bind 0.0.0.0:8000 \
    --workers 4 \
    --timeout 30 \
    --graceful-timeout 30 \
    --max-requests 1000 \
    --max-requests-jitter 100 \
    --forwarded-allow-ips="10.0.0.0/8,172.16.0.0/12"
  ```
- **FastAPI / Starlette (multi-worker ASGI via Gunicorn + `uvicorn-worker`):**
  Install the standalone **`uvicorn-worker`** package (`uv add uvicorn-worker`)
  — `uvicorn.workers.UvicornWorker` is deprecated in favor of
  `uvicorn_worker.UvicornWorker`:
  ```bash
  gunicorn app.main:app \
    -k uvicorn_worker.UvicornWorker \
    --bind 0.0.0.0:8000 \
    --workers 4 \
    --graceful-timeout 30 \
    --forwarded-allow-ips="127.0.0.1,172.16.0.0/12"
  ```
- **FastAPI / ASGI with Granian (Rust-backed single binary):**
  ```bash
  granian --interface asgi --host 0.0.0.0 --port 8000 --workers 4 app.main:app
  ```
- **Container orchestrators (Cloud Run, ECS, Kubernetes):** Prefer `1` async
  Uvicorn worker per container replica and scale horizontally by replica count
  for simpler memory accounting and clean `SIGTERM` draining.

## 4. Nginx Reverse Proxy Baseline (VPS / Docker Compose)

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name app.example.com;

    ssl_certificate     /etc/letsencrypt/live/app.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/app.example.com/privkey.pem;
    ssl_protocols       TLSv1.2 TLSv1.3;

    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;

    # Bound maximum upload/request size at the edge before hitting Python workers.
    client_max_body_size 10m;

    location /static/ {
        alias /srv/app/staticfiles/;
        expires 30d;
        # Nginx drops parent server-level add_header directives whenever a location
        # defines any add_header — re-declare security headers (or include a shared snippet).
        add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;
        add_header X-Content-Type-Options "nosniff" always;
        add_header X-Frame-Options "DENY" always;
        add_header Cache-Control "public, immutable";
    }

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        # On internet-facing edge Nginx, overwrite X-Forwarded-For with $remote_addr so clients cannot
        # spoof IPs to bypass rate limits. Behind a trusted CDN/ALB, configure set_real_ip_from + real_ip_header.
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 30s;
        proxy_connect_timeout 5s;
    }
}
```
