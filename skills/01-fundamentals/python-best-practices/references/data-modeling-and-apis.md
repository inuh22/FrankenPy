# Data Modeling, Trust Boundaries, and Public APIs (Python 3.11+)

## Choosing the Right Data Container

| Need | Best Primitive | Why |
|---|---|---|
| Internal immutable value object | `@dataclass(frozen=True, slots=True)` | Fast, hashable, zero runtime dependency, catches accidental mutation |
| External untrusted payload (HTTP/JSON/env) | Pydantic v2 `BaseModel` (`ConfigDict(extra="forbid")`) | Runtime schema validation, coercion control, clear errors |
| Dictionary wire contract without class overhead | `TypedDict` (`total=True` / `NotRequired`) | Static checking for JSON-like dicts |
| String/integer domain enumerations | `enum.StrEnum` (3.11+) / `enum.IntEnum` | Serializes cleanly while remaining type-safe |
| Domain identifier safety | `typing.NewType("TenantId", str)` | Zero runtime cost, stops swapping `UserId` and `TenantId` |

## Pydantic v2 & SQLAlchemy 2.x Boundary Patterns

```python
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column


class PlanTier(StrEnum):
    FREE = "free"
    PRO = "pro"
    ENTERPRISE = "enterprise"


class Base(DeclarativeBase):
    pass


class CustomerRow(Base):
    __tablename__ = "customers"
    id: Mapped[str] = mapped_column(primary_key=True)
    name: Mapped[str]
    plan: Mapped[str]


class CustomerIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=120)
    plan: PlanTier


class CustomerOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    name: str
    plan: PlanTier


def load_customer(session: Session, customer_id: str) -> CustomerOut | None:
    record = session.get(CustomerRow, customer_id)  # SQLAlchemy 2.x, never .query().get()
    if record is None:
        return None
    return CustomerOut.model_validate(record)  # Pydantic v2, never .from_orm()
```

- **Money & decimal arithmetic:** Use `decimal.Decimal` (or integer minor units like `amount_cents: int` paired with currency code) for prices, balances, and tax calculations — never binary `float`.

## Public API & Docstring Standards

- Keyword-only boolean/optional flags: `def export_csv(rows: Iterable[Row], *, include_header: bool = True, delimiter: str = ",") -> str:`
- Explain **contracts, invariants, side effects, and raised exceptions** in public docstrings (Google or NumPy style); omit trivial docstrings on private one-liners.
- Avoid `warnings.deprecated()` unless your minimum Python version is **3.13+** (or use `typing_extensions.deprecated`).
- Discriminated unions: attach a `Literal[...]` tag field (`type: Literal["card"]`) and branch with exhaustive `match` + `assert_never`.
