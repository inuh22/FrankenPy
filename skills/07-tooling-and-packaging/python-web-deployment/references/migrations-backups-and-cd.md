# Health Probes, Static/Media, Pre-Deploy Migrations, Backups & Container OIDC CD

## 1. Liveness (`/healthz`) vs. Readiness (`/readyz`) Probes

Never query Postgres or Redis inside `/healthz` (liveness): if the database has a
3-second blip, liveness failures trigger simultaneous container restarts across
every replica, turning a transient glitch into a full outage.

```python
from fastapi import APIRouter, HTTPException, Request, status
from sqlalchemy import text

router = APIRouter(tags=["health"])


@router.get("/healthz")
async def liveness() -> dict[str, str]:
    """Process-only liveness check — zero external I/O."""
    return {"status": "ok"}


@router.get("/readyz")
async def readiness(request: Request) -> dict[str, str]:
    """Dependency check — removes replica from load balancer if DB is unreachable."""
    try:
        async with request.app.state.engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
    except Exception as exc:  # noqa: BLE001 — fail closed on readiness probe
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database unavailable",
        ) from exc
    return {"status": "ready"}
```

## 2. Static Assets & Persistent Object-Storage Media

- **Django static files (`collectstatic` + WhiteNoise):**
  ```python
  # settings/production.py
  MIDDLEWARE = [
      "django.middleware.security.SecurityMiddleware",
      "whitenoise.middleware.WhiteNoiseMiddleware",
      # ...
  ]
  STATIC_URL = "/static/"
  STATIC_ROOT = BASE_DIR / "staticfiles"
  STORAGES = {
      "default": {
          # Persistent S3/R2/GCS object storage for user uploads (never ephemeral container disk).
          "BACKEND": "storages.backends.s3.S3Storage",
      },
      "staticfiles": {
          "BACKEND": "whitenoise.storage.CompressedManifestStaticFilesStorage",
      },
  }
  ```
- Run `python manage.py collectstatic --noinput` during image build so hashed
  static files are baked into the immutable container image.
- Serve user uploads from a separate storage domain/CDN bucket with
  `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff` (never
  execute uploaded SVG/HTML on your primary app origin).

## 3. Pre-Deploy Database Migrations (Single Release Job)

Never put `alembic upgrade head` or `manage.py migrate` inside your web
container's startup command when running multiple replicas — concurrent
migrations race and can corrupt or lock `alembic_version` / `django_migrations`.

1. Run migrations once in a dedicated **pre-deploy release job** (e.g., PaaS
   `release_command`, ECS run-task, or Compose one-off `docker compose run --rm
   web uv run alembic upgrade head`) using expand-contract migrations compatible
   with both the old and new app revisions.
2. Only roll out the new web replicas after the release migration job exits `0`.

## 4. PostgreSQL Backups, WAL/PITR & Restore Drills

- **Logical backups (`pg_dump`):** Schedule daily encrypted `pg_dump -Fc`
  snapshots shipped to a separate account/bucket with object-lock retention.
- **Point-in-Time Recovery (PITR):** On production Postgres, enable continuous
  WAL archiving (managed Postgres PITR or `pgBackRest`/`WAL-G`) so accidental
  `DELETE`/`DROP` mistakes can be recovered to the exact second.
- **Unverified backups do not exist:** Automate a monthly restore drill into an
  isolated ephemeral database and verify row counts + schema integrity.

## 5. Container CD with GitHub Actions OIDC (GHCR + Immutable Digest + Rollback)

Publish images by immutable SHA digest with keyless OIDC and deploy the exact
digest (never floating `:latest`), so rollback is a single re-deploy of the
previous digest:

```yaml
name: Build and Deploy Web Image
on:
  push:
    branches: [main]

permissions: {}

jobs:
  build-push:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    permissions:
      contents: read
      packages: write
      id-token: write
      attestations: write
    steps:
      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2
        with:
          persist-credentials: false
      - id: image
        run: echo "name=ghcr.io/${GITHUB_REPOSITORY,,}" >> "$GITHUB_OUTPUT"
      - uses: docker/login-action@b45d80f862d83dbcd57f89517bcf500b2ab88fb2 # v4.0.0
        with:
          registry: ghcr.io
          username: ${{ github.actor }}
          password: ${{ secrets.GITHUB_TOKEN }}
      - id: build
        uses: docker/build-push-action@bcaf50e3148a3789d4776c9898720312d282c8b0 # v6.19.2
        with:
          context: .
          push: true
          tags: ${{ steps.image.outputs.name }}:${{ github.sha }}
      - uses: actions/attest@559e405e4120c2b93c4223a2c44d416a5e44903f # v4.1.0
        with:
          subject-name: ${{ steps.image.outputs.name }}
          subject-digest: ${{ steps.build.outputs.digest }}
          push-to-registry: true
```
