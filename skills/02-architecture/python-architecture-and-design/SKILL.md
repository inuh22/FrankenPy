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

**Boundaries:** HTTP/REST/OpenAPI contracts live in
[python-api-design](../python-api-design/SKILL.md); SQL/ORM/caching patterns in
[python-database-engineering](../../06-performance-and-data/python-database-engineering/SKILL.md);
deep authorization/API threat modeling in
[python-auth-and-access-control](../../08-security/python-auth-and-access-control/SKILL.md).

## 1. Pragmatic Ports, Adapters & Dependency Direction

- **Point dependencies inward:** Domain logic depends only on stdlib types and
  small `typing.Protocol` ports — never on FastAPI `Request`, SQLAlchemy
  `Session`, or raw HTTP clients.
- **Thin adapters at the edge:** Transport handlers validate input with
  Pydantic v2 (`extra="forbid"`), extract authenticated principal context, call
  a domain service, and project an explicit response DTO (never return raw ORM
  models or `user.to_dict()`).
- **Explicit composition root:** Wire concrete adapters (DB pools, HTTP
  clients, repositories, services) once at startup (`create_app()` /
  `build_container()`), never via mutable module-level singletons.

```python
from dataclasses import dataclass
from typing import Protocol
from pydantic import BaseModel, ConfigDict, EmailStr, Field


# Edge adapter schemas (live in the HTTP/CLI adapter layer, not the core domain):
class CreateUserInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: EmailStr
    display_name: str = Field(min_length=1, max_length=120)


class UserPublicDTO(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    display_name: str


class UserRepository(Protocol):
    def create(self, *, tenant_id: str, email: str, display_name: str) -> UserPublicDTO: ...


@dataclass(frozen=True)
class UserService:
    repo: UserRepository

    def register_user(self, *, tenant_id: str, payload: dict[str, object]) -> UserPublicDTO:
        validated = CreateUserInput.model_validate(payload)
        return self.repo.create(
            tenant_id=tenant_id,
            email=str(validated.email),
            display_name=validated.display_name,
        )
```

## 2. Complexity Control, SOLID & Refactoring

- **Deep modules (Ousterhout):** Prefer fewer modules with simple interfaces
  hiding real complexity over dozens of shallow pass-through wrappers.
- **Composition over inheritance:** Favor `Protocol` + dataclass/function
  composition over deep class hierarchies.
- **Rule of Three & anti-duplication:** Search the codebase before adding a new
  helper; duplicate small local logic twice before abstracting a shared
  generalization on the third real use case.
- **Refactor with tests green:** Make behavior-preserving structural edits in
  small, verifiable commits separate from feature changes.

## 3. Security Boundaries in Architecture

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
