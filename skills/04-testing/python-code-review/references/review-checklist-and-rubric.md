# Python PR Review Checklist, Silent Bugs, and Test-Gap Rubric

## Severity Decision Matrix

| Severity | Criteria | Merge Gate |
|---|---|---|
| **`CRITICAL`** | High/Critical security flaw (secrets, SQLi, BOLA, SSRF, unsafe subprocess/deserialization, fail-open auth — graded via Category 8 rubric), data corruption, race on shared state, unawaited coroutine dropping work, bare `except:` / `except BaseException:` swallowing `CancelledError` or failing open on auth boundaries | Block merge |
| **`WARNING`** | Medium/Low security hardening note, missing boundary/negative tests, unbounded queries/retries/fan-out, N+1 query loop, overly broad `except Exception: pass` on non-security paths, missing outbound timeouts, breaking public API change | Fix or justify before merge |
| **`NOTE`** | Naming clarity, simplification, redundant comments/docstrings | Author's discretion |

## High-Yield Diff Audit Questions

1. **Trust boundary:** Does any untrusted input reach SQL, filesystem paths, subprocesses, YAML/pickle, URLs, or templates without validation?
2. **Auth & tenancy:** Does every new endpoint/query scope by authenticated `tenant_id`/`owner_id`?
3. **Async & concurrency:** Any blocking I/O (`requests`, `time.sleep`, sync DB) inside `async def`? Any unbounded `asyncio.gather()`? Any `CancelledError` swallowed?
4. **Error handling:** Any `except Exception: pass`, missing `raise ... from exc`, or leaked `str(exc)` in HTTP responses?
5. **Test-gap diff audit:** For every changed `if`/`else`, exception branch, and endpoint in the diff, is there a matching positive **and** negative test?

## Constructive Finding Format

```markdown
- **[CRITICAL] `src/orders/api.py:48` — Missing tenant scope (BOLA, confirmed)**
  - **Issue:** `session.get(Order, order_id)` returns any tenant's order.
  - **Fix:** Filter by `Order.tenant_id == principal.tenant_id` (and `Order.owner_id == principal.user_id` for non-admins) and add a cross-tenant `404` pytest case.
```
