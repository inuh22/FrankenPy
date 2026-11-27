# Exception Hierarchies, Context Managers, and Partial-Failure Batches

## Domain Exception Hierarchy & Causality Chaining

```python
from dataclasses import dataclass, field
from typing import Self


class AppError(Exception):
    """Base error for domain and service failures."""


class ValidationError(AppError):
    pass


class ResourceNotFoundError(AppError):
    pass


def parse_output_format(raw: str) -> str:
    allowed = {"json", "csv"}
    cleaned = raw.strip().lower()
    if cleaned not in allowed:
        raise ValidationError(f"Unsupported format: {cleaned!r}") from None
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

## Cleanup Rules

- Always use `contextlib.ExitStack` when acquiring a variable number of files, locks, or DB handles.
- Catch specific exception classes (`OSError`, `ValueError`, `httpx.HTTPError`), never bare `except:` or broad `except BaseException:`.
- Remember `assert` is stripped under `python -O`; never use it for input validation or security enforcement.
