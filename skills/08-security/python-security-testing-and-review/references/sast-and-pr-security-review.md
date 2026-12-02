# SAST, Code-Level Security Review, and Stateful Authz Testing

## Policy B — Defensive Code Review & SAST Reporting Standard

In source-code review, pull-request audits, and static analysis:
- **NEVER apply *"No Exploit = No Report"*.** Report every genuine code-level vulnerability, missing security control, weak default, or unsafe sink even if live exploitability cannot be demonstrated in the current environment.
- Label every finding with an explicit verification status:
  - **`confirmed`** — vulnerable code path directly verified in source/tests.
  - **`suspected`** — dangerous pattern observed; exploitability depends on upstream routing/config.
  - **`needs-verification`** — missing context (e.g., runtime IAM policy, WAF/reverse-proxy behavior, external service config).
- Require concrete file paths, line ranges, CWE/OWASP mapping, impact, and a minimal secure patch.

## Automated Python Security Tooling Stack

Pin scanner versions in your lockfile (`uv run ...`) or pass explicit pinned versions to `uvx --from ...` so CI runs remain reproducible:

| Tool | Scope | Key Invocation |
|---|---|---|
| **Ruff (`S` rules)** | Fast AST security checks (Bandit-equivalent rules) | `uv run ruff check --select S .` |
| **Bandit** | Python AST security scanner with confidence/severity scoring | `uvx --from 'bandit==1.8.3' bandit -r . -c pyproject.toml` |
| **Semgrep** | Cross-function taint & framework-specific rules (`p/python`, `p/owasp-top-ten`) | `uvx --from 'semgrep==1.118.0' semgrep --config p/python --error .` |
| **CodeQL** | Interprocedural dataflow / taint analysis in CI | GitHub Actions CodeQL default or advanced workflow |
| **pip-audit** | Dependency CVE auditing against PyPA / OSV | `uvx --from 'pip-audit==2.10.1' pip-audit -r exported-req.txt --no-deps` |

## Stateful `pytest` BOLA, BOPLA & Concurrency TOCTOU Regression Patterns

Never test only the happy path (`200 OK` as owner). Every object-scoped endpoint MUST have negative cross-tenant/cross-user BOLA tests, mass-assignment BOPLA tests (asserting both `422` and unchanged DB state), and concurrent TOCTOU race tests (`asyncio.Barrier`) for balance/coupon/quota endpoints:

```python
import asyncio
import pytest

def test_user_cannot_read_other_users_order(client, alice_headers, bob_order_id):
    resp = client.get(f"/api/v1/orders/{bob_order_id}", headers=alice_headers)
    assert resp.status_code in (403, 404)

def test_unauthenticated_request_rejected(client, bob_order_id):
    resp = client.get(f"/api/v1/orders/{bob_order_id}")
    assert resp.status_code == 401

@pytest.mark.parametrize("malicious_next", ["//evil.example", "/\\evil.example", "https://evil.example"])
def test_open_redirect_blocked(client, malicious_next):
    resp = client.get("/login", params={"next": malicious_next}, follow_redirects=False)
    location = resp.headers.get("location", "")
    assert "evil.example" not in location


def test_profile_update_blocks_mass_assignment_bopla(client, alice_headers, db_session, alice_id):
    resp = client.patch(
        "/api/v1/users/me",
        headers=alice_headers,
        json={"display_name": "Alice", "is_admin": True, "role": "superadmin"},
    )
    assert resp.status_code == 422
    user = db_session.get(User, alice_id)
    assert user.is_admin is False


@pytest.mark.asyncio
async def test_single_use_coupon_redemption_resists_toctou_race(async_client, alice_headers, coupon_code):
    barrier = asyncio.Barrier(2)

    async def redeem_once() -> int:
        await barrier.wait()
        resp = await async_client.post(
            "/api/v1/coupons/redeem",
            headers=alice_headers,
            json={"code": coupon_code},
        )
        return resp.status_code

    statuses = await asyncio.gather(redeem_once(), redeem_once())
    assert sorted(statuses) == [200, 409]
```

## PR Security Review Checklist

1. Input boundaries: Pydantic `extra="forbid"`, size limits, no `eval`/`pickle`/`yaml.load`.
2. Auth & authz: every new route has explicit authentication + object/tenant-scoped authorization.
3. Database: parameterized queries only; dynamic identifiers allowlisted via `psycopg.sql.Identifier`.
4. Outbound calls: SSRF guard (`https`, global IP check, `follow_redirects=False`, timeouts).
5. Secrets & logging: `SecretStr`, no hardcoded tokens, recursive redactor active, RFC 9457 error responses.
