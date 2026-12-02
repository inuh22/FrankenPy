# Exception Hierarchies, Context Managers, and Partial-Failure Batches

## Domain Exception Hierarchy & Causality Chaining

```python
from dataclasses import dataclass, field
from typing import Self


class AppError(Exception):
    """Base error for domain and service failures."""


class DomainValidationError(AppError):
    """Distinct from Pydantic/Django ValidationError to avoid import collisions."""


class ResourceNotFoundError(AppError):
    pass


def parse_output_format(raw: str) -> str:
    allowed = {"json", "csv"}
    cleaned = raw.strip().lower()
    if cleaned not in allowed:
        raise DomainValidationError(f"Unsupported format: {cleaned!r}") from None
    return cleaned


class ManagedResource:
    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def close(self) -> None:
        pass
```

## Partial-Failure Batch Result Pattern

```python
@dataclass(frozen=True, slots=True)
class BatchFailure:
    item_id: str
    error_code: str


@dataclass(frozen=True, slots=True)
class BatchResult:
    succeeded_ids: tuple[str, ...] = ()
    failures: tuple[BatchFailure, ...] = field(default_factory=tuple)

    @property
    def ok(self) -> bool:
        return not self.failures
```

## Global Web Exception-Handler Mapping (FastAPI / DRF)

Translate domain exceptions once at the HTTP boundary instead of repeating
`try/except` blocks in every route:

```python
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

app = FastAPI()

_STATUS_MAP: dict[type[AppError], tuple[int, str]] = {
    DomainValidationError: (422, "Validation Failed"),
    ResourceNotFoundError: (404, "Resource Not Found"),
}


@app.exception_handler(AppError)
async def app_error_handler(_request: Request, exc: AppError) -> JSONResponse:
    status_code, title = _STATUS_MAP.get(type(exc), (400, "Bad Request"))
    return JSONResponse(
        status_code=status_code,
        media_type="application/problem+json",
        content={"type": "about:blank", "title": title, "status": status_code, "detail": title},
    )
```

For Django DRF custom `EXCEPTION_HANDLER` wiring and unhandled `500` error
privacy, see [fail-closed-rfc9457.md](../../../08-security/python-security-logging-and-errors/references/fail-closed-rfc9457.md).

## Cleanup Rules

- Always use `contextlib.ExitStack` when acquiring a variable number of files, locks, or DB handles.
- Catch specific exception classes (`OSError`, `ValueError`, `httpx.HTTPError`), never bare `except:` or broad `except BaseException:`.
- Remember `assert` is stripped under `python -O`; never use it for input validation or security enforcement.
