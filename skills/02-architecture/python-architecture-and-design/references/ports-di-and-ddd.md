# Ports, Dependency Injection, Bounded Contexts, and ADRs

## Pragmatic Hexagonal Layout in Python

Only introduce a `Protocol` port when you actually need to decouple I/O (DB, HTTP, payment provider, clock) for testing or swapping implementations — never wrap pure functions in useless interfaces.

- **Domain (`domain/`):** Pure dataclasses, enums, value objects, domain exceptions, and policy rules. Zero framework imports.
- **Services (`services/`):** Orchestrate use cases using `Protocol` ports; enforce authorization and invariants.
- **Adapters (`adapters/`):** FastAPI routers, SQLAlchemy repositories, `httpx` clients, background job consumers.
- **Composition Root (`app.py` / `bootstrap.py`):** Construct settings (via lazy `get_settings()`), DB engines, and services in one place and inject them into routers/workers.

## DDD Essentials Without Bloat

- **Bounded Contexts:** Keep separate domain models per subdomain (e.g., `BillingCustomer` vs `SupportCustomer`) instead of one 80-column God `User` model.
- **Value Objects:** Use `@dataclass(frozen=True, slots=True)` with validation in `__post_init__` (e.g., `Money(amount_cents: int, currency: Currency)`).
- **Domain Events:** Record explicit facts (`OrderPaid`) and publish via a transactional outbox rather than firing side-effect HTTP calls inside an uncommitted DB transaction.

## Concise ADR Template (`docs/adr/0001-title.md`)

```markdown
# ADR-0001: <Short Decision Title>

- **Status:** Proposed | Accepted | Superseded by ADR-XXXX
- **Date:** YYYY-MM-DD

## Context
What problem, constraint, or security requirement forces a decision now?

## Options Considered
1. Option A — pros / cons
2. Option B — pros / cons

## Decision
State the chosen option and the decisive trade-offs.

## Consequences
Operational, security, migration, and maintenance impacts (positive and negative).
```
