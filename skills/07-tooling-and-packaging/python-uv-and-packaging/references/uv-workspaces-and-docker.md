# `uv` Workspaces, Multi-Stage Docker Builds, and PEP 723 Inline Scripts

## `uv` Workspaces (Monorepos)

```toml
# Root pyproject.toml
[tool.uv.workspace]
members = ["packages/*"]
```

A workspace shares one root `uv.lock` across sibling packages while preserving isolated per-package `pyproject.toml` dependency declarations.

## Hardened Multi-Stage Docker Build with `uv`

```dockerfile
# Pin base images by digest in production
FROM python:3.13-slim AS builder
COPY --from=ghcr.io/astral-sh/uv:0.9.0 /uv /uvx /bin/
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-install-project --no-dev
COPY src ./src
RUN uv sync --locked --no-dev

FROM python:3.13-slim AS runtime
RUN useradd --create-home --uid 10001 appuser
WORKDIR /app
COPY --from=builder --chown=appuser:appuser /app/.venv /app/.venv
COPY --from=builder --chown=appuser:appuser /app/src /app/src
ENV PATH="/app/.venv/bin:$PATH"
USER appuser
ENTRYPOINT ["python", "-m", "my_package"]
```

- Always use `--locked` and `--no-dev`.
- Run as a non-root user (`USER appuser`), never bake `.env` or secrets into image layers (mount via `/run/secrets`).

## PEP 723 Inline Script Metadata

For standalone operational utilities that need third-party deps without polluting a repo venv:

```python
#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["httpx==0.28.1"]
# ///
```

Always pin exact versions inside `# /// script` headers for reproducible execution.
