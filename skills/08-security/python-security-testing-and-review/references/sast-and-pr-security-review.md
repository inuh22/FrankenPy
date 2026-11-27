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

| Tool | Scope | Key Invocation |
|---|---|---|
| **Ruff (`S` rules)** | Fast AST security checks (Bandit-equivalent rules) | `ruff check --select S src/` |
| **Bandit** | Python AST security scanner with confidence/severity scoring | `bandit -r src/ -c pyproject.toml` |
| **Semgrep** | Cross-function taint & framework-specific rules (`p/python`, `p/owasp-top-ten`) | `semgrep --config p/python --error src/` |
| **CodeQL** | Interprocedural dataflow / taint analysis in CI | GitHub Actions CodeQL default or advanced workflow |
| **pip-audit** | Dependency CVE auditing against PyPA / OSV | `pip-audit -r exported-req.txt --no-deps` |

## Stateful `pytest` BOLA / Authz Regression Test Pattern

Never test only the happy path (`200 OK` as owner). Every object-scoped endpoint MUST have negative cross-tenant / cross-user authorization tests:

```python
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
```

## PR Security Review Checklist

1. Input boundaries: Pydantic `extra="forbid"`, size limits, no `eval`/`pickle`/`yaml.load`.
2. Auth & authz: every new route has explicit authentication + object/tenant-scoped authorization.
3. Database: parameterized queries only; dynamic identifiers allowlisted via `psycopg.sql.Identifier`.
4. Outbound calls: SSRF guard (`https`, global IP check, `follow_redirects=False`, timeouts).
5. Secrets & logging: `SecretStr`, no hardcoded tokens, recursive redactor active, RFC 9457 error responses.
