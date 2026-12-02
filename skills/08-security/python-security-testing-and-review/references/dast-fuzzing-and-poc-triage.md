# Authorized DAST, Fuzzing, and PoC Triage

## Mandatory Authorization Gate (`[DAST-AUTH-01]`)

Before running **any** active dynamic scanner, exploit probe, brute-force check, or fuzzing harness against a live or staging target:
1. Verify explicit written authorization and exact scope (target hostnames, environments, time window, rate limits).
2. Never run destructive payloads against production systems or third-party infrastructure.
3. Prefer isolated ephemeral staging environments or local test containers.

## Policy B — Strict Scope of *"No Exploit = No Report"*

- In **live DAST / authorized penetration testing / bug-bounty triage**, proof-of-concept (PoC) validation prevents noisy scanner false positives: confirm whether a live endpoint is actually reachable and reproducible before escalating it as a confirmed live exploit.
- **Boundary rule:** If you also have source-code access, unexploited code defects MUST still be reported separately as **defensive SAST/code-review findings** (`suspected` / `needs-verification`) — never silently discarded.

## Python Fuzzing & Property-Based Security Testing

Use **Hypothesis** (property-based testing) and **Atheris** (coverage-guided libFuzzer for Python) on parsers, path validators, URL sanitizers, and token decoders:

```python
from hypothesis import given, strategies as st

@given(st.text(max_size=256))
def test_redirect_sanitizer_never_returns_external_host(raw_target: str):
    cleaned = sanitize_redirect_path(raw_target)
    assert cleaned.startswith("/")
    assert not cleaned.startswith("//")
    assert "\\" not in cleaned
    assert not any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned)
```

## In-Process OpenAPI Contract Fuzzing (`Schemathesis` + ASGI)

Run capped, deterministic contract fuzzing directly against your FastAPI/Starlette
ASGI app in CI without deploying a separate staging server:

```python
import schemathesis
from hypothesis import settings

schema = schemathesis.openapi.from_asgi("/openapi.json", app)


@schema.parametrize()
@settings(max_examples=25, deadline=None)
def test_openapi_endpoints_never_500_or_violate_schema(case):
    response = case.call_asgi()
    case.validate_response(response)
```

## DAST Triage Workflow

1. **Reconnaissance & Inventory (within scope):** Enumerate OpenAPI specs, active routes, auth schemes, and response headers.
2. **Automated Baseline (non-destructive):** Run OWASP ZAP baseline / Schemathesis (OpenAPI stateful property fuzzer against staging) with explicit rate limits.
3. **Manual Verification of High-Value Controls:** Test BOLA (swap IDs between Test User A and Test User B), BFLA (call admin routes as standard user), JWT algorithm/signature tampering, SSRF callback tests to controlled listener, and rate-limit enforcement.
4. **Evidence & Remediation:** Record reproducible `curl`/Python request-response transcripts (with test credentials redacted), map to OWASP/CWE, and convert every confirmed finding into a permanent `pytest` security regression test.
