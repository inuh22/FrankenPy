---
name: python-architecture-and-design
description: >-
  Pragmatic modular architecture and software design in Python: ports and
  adapters with Protocol, clean dependency direction, explicit startup
  composition/DI, DDD bounded contexts, SOLID, deep modules, KISS, Rule of
  Three, refactoring smells, anti-duplication, and Architecture Decision
  Records (ADRs). Use when designing service architecture, module boundaries,
  refactoring tangled code, or recording ADRs.
---

# Python Architecture & Software Design

Build Python systems with clear boundaries, minimal ceremony, and explicit
trust seams. Avoid "clean architecture theatre" (six pass-through layers for a
trivial CRUD query) while preserving strict separation between untrusted I/O,
authorization policy, and domain logic. Read
[`../../../GUARDRAILS.md`](../../../GUARDRAILS.md) first.

**Boundaries:** Package layout and scaffolding live in
[python-project-structure](../../01-fundamentals/python-project-structure/SKILL.md);
language idioms and data modeling in
[python-best-practices](../../01-fundamentals/python-best-practices/SKILL.md);
framework-specific patterns in
[fastapi-expert](../fastapi-expert/SKILL.md) and
[django-expert](../django-expert/SKILL.md); HTTP/REST/OpenAPI
contracts in [python-api-design](../python-api-design/SKILL.md); SQL/ORM/caching
patterns in
[python-database-engineering](../../06-performance-and-data/python-database-engineering/SKILL.md);
deep authorization/API threat modeling in
[python-auth-and-access-control](../../08-security/python-auth-and-access-control/SKILL.md).

## 1. 3-Tier Complexity Ladder (Start Simple, Escalate Only on Evidence)

Choose the simplest architecture that preserves security boundaries and testability:

| Tier | When to Use | Structure |
| --- | --- | --- |
| **Tier 1 — Framework-Idiomatic Modular Monolith (Default)** | Most Django & FastAPI web apps (CRUD + business workflows, 1–2 teams) | Cohesive feature/domain packages (`orders/`, `billing/`), thin route/view handlers validating edge DTOs, plain service functions owning the DB transaction and calling ORM/SQL directly |
| **Tier 2 — Targeted `Protocol` Ports** | Web apps integrating external I/O (Stripe, email, LLM, webhooks, clocks) | Keep Tier 1 for your own DB; introduce small `typing.Protocol` ports **only** at third-party I/O boundaries for clean fakes and retries |
| **Tier 3 — Full Hexagonal / DDD** | Large multi-context domains with complex invariants & independent teams | Explicit bounded contexts, domain value objects, repository ports, and transactional outbox events (see [references/ports-di-and-ddd.md](references/ports-di-and-ddd.md)) |

### Choosing Django vs. FastAPI

| Need | Prefer |
| --- | --- |
| Batteries-included web app, admin UI, built-in sessions/CSRF/ORM/migrations, server-rendered HTML/HTMX or DRF APIs | **Django 5.2 LTS / 6.x** ([django-expert](../django-expert/SKILL.md)) |
| High-concurrency async JSON APIs, OpenAPI-first Pydantic v2 microservices, SSE/WebSockets, custom SQLAlchemy 2.x data layers | **FastAPI / Starlette** ([fastapi-expert](../fastapi-expert/SKILL.md)) |

## 2. Clean Boundaries, Transaction Ownership & Targeted Ports

- **Validate at the HTTP/CLI edge, keep domain services framework-free:** Edge
  handlers parse untrusted payloads with Pydantic v2 (`extra="forbid"`; note
  `EmailStr` requires the `pydantic[email]` extra) or explicit DRF serializers,
  extract the authenticated `Principal`, call a service function, and return an
  explicit response DTO (never raw ORM models).
- **Own DB transactions at the service boundary:** Open `with session.begin():`
  / `async with session.begin():` / `with transaction.atomic():` once per use
  case inside the service layer — never scattered across nested helper calls,
  and keep external HTTP calls outside open DB transactions.
- **Explicit composition root:** Wire DB engines, shared `httpx.AsyncClient`,
  and external adapters once at startup (`lifespan` / `create_app()`), never via
  mutable module-level singletons.

```python
from dataclasses import dataclass
from typing import Protocol

from pydantic import BaseModel, ConfigDict, EmailStr, Field


# Edge adapter schemas (HTTP/CLI layer — EmailStr requires `pydantic[email]`):
class CreateUserRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: EmailStr
    display_name: str = Field(min_length=1, max_length=120)


class UserPublicDTO(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    display_name: str


# Tier 2 targeted port (use for external I/O or swappable boundaries — skip for trivial CRUD):
class WelcomeMailer(Protocol):
    def send_welcome(self, *, recipient_email: str, display_name: str) -> None: ...


@dataclass(frozen=True)
class RegisterUserCommand:
    tenant_id: str
    email: str
    display_name: str


def register_user(cmd: RegisterUserCommand, *, create_record, mailer: WelcomeMailer) -> UserPublicDTO:
    """Service layer owns validation invariants and side-effect ordering without HTTP coupling."""
    user = create_record(tenant_id=cmd.tenant_id, email=cmd.email, display_name=cmd.display_name)
    mailer.send_welcome(recipient_email=cmd.email, display_name=cmd.display_name)
    return UserPublicDTO.model_validate(user)
```

## 3. Complexity Control, SOLID & Refactoring

- **Deep modules (Ousterhout):** Prefer fewer modules with simple interfaces
  hiding real complexity over dozens of shallow pass-through wrappers.
- **Composition over inheritance:** Favor `Protocol` + dataclass/function
  composition over deep class hierarchies.
- **Rule of Three & anti-duplication:** Search the codebase before adding a new
  helper; duplicate small local logic twice before abstracting a shared
  generalization on the third real use case.
- **Refactor with tests green:** Make behavior-preserving structural edits in
  small, verifiable commits separate from feature changes.

## 4. Security Boundaries in Architecture

- **Explicit trust boundaries:** Treat every external adapter (HTTP, queue,
  webhook, CLI, file upload) as untrusted; validate & normalize at the edge.
- **Verifiable authorization seams:** Centralize object/tenant authorization
  checks at domain/repository boundaries so handlers cannot accidentally bypass
  policy (see
  [python-auth-and-access-control](../../08-security/python-auth-and-access-control/SKILL.md)).
- **Document trade-offs with ADRs:** Record non-obvious architectural and
  security decisions (context, options, decision, consequences) in
  `docs/adr/NNNN-short-title.md`.

## References

- [Ports, Dependency Injection, Bounded Contexts & ADRs](references/ports-di-and-ddd.md)
- [SOLID, Deep Modules, Complexity & Refactoring Catalog](references/solid-complexity-and-refactoring.md)

---
_Provenance: Consolidated from `agent-skills-standard/python-architecture`, `common-architecture-audit` & `system-design-principles` (MIT), and `software-engineering-skills/python-design-patterns`, `clean-architecture`, `domain-driven-design`, `software-design-principles`, `software-design-complexity`, `refactoring-patterns`, `anti-duplication`, & `architecture-decision-records` (MIT). See [SOURCES.md](../../../SOURCES.md)._
