# Ports, Dependency Injection, Bounded Contexts, and ADRs

## Tier 1 → Tier 3 Architecture Escalation Guide

- **Tier 1 (Modular Monolith — default):** Organize by domain vertical (`orders/`, `billing/`, `accounts/`) rather than flat technical buckets (`all_models.py`, `all_views.py`). Keep views/routers thin, put business logic and DB transaction boundaries in `services.py`, and use your ORM directly.
- **Tier 2 (Targeted `Protocol` Ports):** Add `typing.Protocol` interfaces only at external third-party I/O boundaries (payments, email, search, clocks) so unit tests stay fast without monkeypatching HTTP libraries.
- **Tier 3 (Pragmatic Hexagonal / DDD — large multi-context systems only):** Only introduce repository ports and separate domain entities when domain complexity genuinely justifies decoupling persistence from business rules:

- **Domain (`domain/`):** Pure dataclasses, enums, value objects, domain exceptions, and policy rules. Zero framework imports.
- **Services (`services/`):** Orchestrate use cases, own the DB transaction boundary, and enforce authorization and invariants.
- **Adapters (`adapters/`):** FastAPI routers, Django views, SQLAlchemy/Django persistence, `httpx` clients, background job consumers.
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
