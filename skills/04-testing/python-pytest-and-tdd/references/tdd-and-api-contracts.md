# TDD Anti-Slop Rules, API Contract Testing, and Test Documentation

## RED Phase Failure Taxonomy

| Outcome | Meaning | Action |
|---|---|---|
| **`expected_red`** | Test fails on the exact missing behavior / assertion | Proceed to GREEN |
| **`invalid_red`** | Test fails due to `SyntaxError`, `ImportError`, typo, or fixture setup bug | Fix the test before touching production code |
| **`unexpected_green`** | New test passes before implementing the fix/feature | Test does not reproduce the bug — strengthen assertions |

## Anti-Slop Rules (Preventing Rubber-Stamp Tests)

- Never weaken an assertion just to turn a failing test green.
- Never assert only `result is not None` or `status_code != 500` when an exact contract exists.
- Never write tautological mocks (`mock.return_value = 42; assert mock() == 42`).
- Always verify behavior by running the actual `pytest` command after the final code edit (verification-before-completion).

## API Contract & Security Regression Testing

For every FastAPI / Django DRF endpoint:
1. Validate response JSON against the declared Pydantic v2 response schema (or OpenAPI spec via Schemathesis).
2. Verify the service's declared error envelope (RFC 9457 `application/problem+json` for greenfield APIs, or the repository's documented error convention per `GUARDRAILS.md`) on `400`/`404`/`422`/`500` without leaking tracebacks or internal paths.
3. Verify unauthenticated (`401`), unauthorized role (`403`), cross-tenant BOLA (`403`/`404`), and extra-field rejection (`422`).

## Concise Test Naming & Documentation

- Name tests `test_<subject>_<condition>_<expected_outcome>` (e.g., `test_transfer_insufficient_funds_raises_domain_error`).
- Add a one-line docstring only when explaining *why* a non-obvious edge case or security regression exists (e.g., `"""Regression for CVE/issue #142: reject backslash open redirects."""`).
