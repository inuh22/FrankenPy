# SOLID, Deep Modules, Complexity Control, and Refactoring Catalog

## Deep Modules vs Shallow Wrappers (Ousterhout)

- **Deep module:** Small, stable interface hiding substantial implementation details (e.g., `safe_extract_tar(archive, dest)` encapsulating PEP 706 filters, byte limits, and path verification).
- **Shallow module (red flag):** A class or function whose signature is as complex as its body, or a pass-through layer (`Controller -> Facade -> Manager -> Helper -> Repo`) that adds indirection without hiding decisions.

## Practical SOLID in Python

- **Single Responsibility:** A module has one coherent reason to change (e.g., separate HTTP serialization from billing calculation).
- **Open/Closed via Composition:** Pass callables or `Protocol` collaborators rather than subclassing base classes.
- **Liskov Substitution:** Subtypes/implementations must honor preconditions, postconditions, and raised exception contracts.
- **Interface Segregation:** Keep `Protocol`s tiny (1–3 methods); a service that only reads users takes `UserReader`, not a 20-method `UserRepository`.
- **Dependency Inversion:** High-level business policy defines the `Protocol`; adapters implement it.

## High-Value Refactorings

| Code Smell | Refactoring | Safeguard |
|---|---|---|
| Long function mixing parsing, policy, and DB writes | Extract cohesive pure helper functions; keep I/O at the edges | Lock behavior with unit tests before moving code |
| Boolean flag parameter switching two unrelated behaviors | Split into two explicit functions or keyword-only enum parameter | Deprecate old signature if public |
| Shotgun surgery (one domain change edits 6 files) | Consolidate cohesive logic into one module / value object | Check circular imports |
| Copy-pasted validation across 3+ endpoints | Extract shared Pydantic annotated type / validator (Rule of Three) | Verify error payload contract unchanged |
| Mutable module-level globals | Pass explicit state via dataclass/service parameter | Eliminate hidden test coupling |
