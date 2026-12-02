---
name: python-web-deployment
description: >-
  Production deployment and operations for Python web applications (Django,
  FastAPI, Starlette, Flask): multi-stage uv Dockerfiles (package = false and
  --no-editable), .dockerignore, non-root USER, PID-1 SIGTERM graceful
  shutdown, Gunicorn, Uvicorn, uvicorn-worker (ASGI), Granian, Nginx reverse
  proxy with proxy_pass and X-Forwarded-Proto, TLS/HSTS, static assets
  (collectstatic, WhiteNoise, CDN) and S3/R2/GCS media storage, /healthz vs
  /readyz probes, pre-deploy single-job DB migrations, PostgreSQL pg_dump and
  WAL/PITR backups, and OIDC container CD. Use when containerizing, configuring
  WSGI/ASGI app servers or Nginx, setting up health probes, DB backups, or
  deploying Python web apps to a VPS, Docker Compose, or managed PaaS. Not for
  PyPI wheel/sdist library publishing (use python-release-pipeline).
---

# Python Web Deployment & Production Operations

Deploy and operate **Django**, **FastAPI**, and **Starlette** web applications
reliably on either a **VPS / Docker Compose + Nginx** or a **managed PaaS /
container platform** — without assuming Kubernetes. Read
[`../../../GUARDRAILS.md`](../../../GUARDRAILS.md) first.

**Boundaries:** PyPI wheel publishing belongs in
[python-release-pipeline](../../../extensions/python-release-pipeline/SKILL.md). Dependency
resolution and `pyproject.toml` live in
[python-uv-and-packaging](../python-uv-and-packaging/SKILL.md); container/base-image
vulnerability scanning & Dependabot in
[python-supply-chain-security](../../08-security/python-supply-chain-security/SKILL.md);
shell entrypoint safety (`exec "$@"`) in
[bash-defensive-patterns](../../../extensions/bash-defensive-patterns/SKILL.md);
DB pool sizing and zero-downtime migrations in
[python-database-engineering](../../06-performance-and-data/python-database-engineering/SKILL.md);
and framework settings in
[django-expert](../../02-architecture/django-expert/SKILL.md) and
[fastapi-expert](../../02-architecture/fastapi-expert/SKILL.md).

## 1. Choose the Simplest Deployment Topology

| Scale / Team Needs | Recommended Topology | Avoid Overbuilding |
| --- | --- | --- |
| Small-to-medium web app, single team | **Managed PaaS** (Render, Fly.io, Railway, Cloud Run, App Runner) + managed Postgres & Redis | Skip hand-rolled Kubernetes clusters |
| Self-hosted / cost-controlled prod | **VPS + Docker Compose + Nginx (or Caddy)** + managed or backed-up Postgres | Skip service meshes until multi-service scale demands them |
| Multi-region / strict compliance | **Managed container orchestrator** (ECS/Fargate, GKE/EKS) + IaC + private VPC | Keep container image & 12-factor contract identical |

## 2. Container Image Hardening (`uv` Multi-Stage Build)

- **Always ship a `.dockerignore`** excluding `.git`, `.venv`, `.env*`,
  `__pycache__`, `tests/`, and local media so secrets and build caches never
  enter the image context.
- **Pin base image digests** (`python:3.13-slim@sha256:...` and pinned `uv`
  image digest) and run as an explicit **non-root `USER`** (`appuser`).
- **Use `uv sync --locked --no-dev`** (`--no-install-project` for apps with
  `[tool.uv] package = false`, or `--no-editable` for packaged apps), set
  `PYTHONUNBUFFERED=1`, and use JSON `exec` form `CMD [...]` (or a shell
  entrypoint ending in `exec "$@"`) so `SIGTERM` reaches the app server directly
  for graceful in-flight request draining.

## 3. Application Servers & Reverse Proxy

| Workload | Recommended Server | Key Production Flags |
| --- | --- | --- |
| **Django WSGI** (standard sync) | `gunicorn myapp.wsgi:application` | `--workers N --graceful-timeout 30 --timeout 30 --forwarded-allow-ips="$PROXY_IPS"` |
| **FastAPI / Starlette / Django ASGI** (single worker in container orchestrator) | `uvicorn app.main:app` | `--host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips="$PROXY_IPS"` |
| **FastAPI / ASGI** (multi-worker on VPS/VM) | `gunicorn app.main:app -k uvicorn_worker.UvicornWorker` *(or **Granian**)* | Install `uvicorn-worker` package (`uvicorn.workers.UvicornWorker` is deprecated!) |

- **Worker sizing:** Start with `2 × CPU_cores + 1` for sync WSGI workers, or
  `1 × CPU_cores` (1 worker per container replica in orchestrators) for async
  ASGI workers, always bounding DB connections across all workers
  (`replicas × workers × pool_size < max_connections`).
- **Reverse proxy (Nginx):** Terminate TLS, set HSTS, forward
  `X-Forwarded-For` and `X-Forwarded-Proto $scheme`, enforce
  `client_max_body_size`, and **never** pass `--forwarded-allow-ips="*"` to an
  app server exposed directly to the public internet (trust only your proxy's
  IP/CIDR).

## 4. Static Assets, User Media & Zero-Downtime Lifecycle

- **Static assets (JS/CSS/images):** Run `manage.py collectstatic --noinput` at
  image build time; serve via **WhiteNoise** (`CompressedManifestStaticFilesStorage`)
  for simple PaaS/container deploys, or Nginx/CDN for high-traffic apps.
- **User-uploaded media:** Never rely on ephemeral container disk; store uploads
  in S3/R2/GCS (`django-storages` or presigned URLs) with `Content-Disposition:
  attachment` and `X-Content-Type-Options: nosniff`.
- **Health probes:** Expose `/healthz` (liveness — process responsive, **no**
  external DB/Redis queries that cause cascading restart storms) separately from
  `/readyz` (readiness — verifies DB/Redis connectivity before receiving traffic).
- **Pre-deploy migrations & backups:** Run `alembic upgrade head` or
  `manage.py migrate --noinput` in a **single release command/job** before
  starting new web replicas — never inside worker startup. Pair automated
  PostgreSQL `pg_dump` + WAL archiving/PITR with scheduled **restore drills**.

## References

- [Hardened `uv` Dockerfiles, App Servers (Gunicorn / Uvicorn / `uvicorn-worker` / Granian) & Nginx](references/docker-servers-and-nginx.md)
- [Static/Media, Health Probes, Pre-Deploy Migrations, Backups & Container OIDC CD](references/migrations-backups-and-cd.md)

---
_Provenance: Original FrankenPy contribution (MIT; Copyright (c) 2026 Juni (inuh22)). See [SOURCES.md](../../../SOURCES.md)._
