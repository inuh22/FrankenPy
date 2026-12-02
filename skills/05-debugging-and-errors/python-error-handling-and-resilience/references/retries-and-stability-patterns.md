# Retries, Idempotency, Circuit Breakers, and Bulkheads

## Retry Decision Rules

| Failure Class | Retry? | Reason |
|---|---|---|
| Network reset / connect timeout / DNS blip | Yes (if idempotent) | Transient transport fault |
| HTTP `429 Too Many Requests` / `503 Service Unavailable` | Yes (honor `Retry-After`, add jitter) | Backpressure / rolling deploy |
| HTTP `400`, `401`, `403`, `404`, `422` | **No** | Client/auth/validation bug; retrying amplifies load |
| `POST` mutation without `Idempotency-Key` | **No** | Risks duplicate charges, emails, or records |

## Exponential Backoff with Jitter (Interactive HTTP vs. Async Worker)

Never use fixed-interval retries (`wait_fixed(1)`): synchronized retries create thundering herds that keep recovering dependencies down. Always use `tenacity.wait_exponential_jitter(...)` with both `stop_after_attempt(...)` and `stop_after_delay(...)` — keeping interactive HTTP retry budgets short (≤ 3–5 s) and reserving longer backoff windows for background workers:

```python
import httpx
from tenacity import (
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    stop_after_delay,
    wait_exponential_jitter,
)


@retry(
    retry=retry_if_exception_type((httpx.TimeoutException, httpx.ConnectError)),
    stop=stop_after_attempt(2) | stop_after_delay(3.0),  # tight interactive HTTP budget
    wait=wait_exponential_jitter(initial=0.2, max=1.0),
    reraise=True,
)
async def fetch_exchange_rate(client: httpx.AsyncClient, currency: str) -> dict[str, object]:
    resp = await client.get(f"/v1/rates/{currency}", timeout=httpx.Timeout(1.5, connect=0.5))
    resp.raise_for_status()
    return resp.json()
```

## Circuit Breaker & Bulkhead Patterns (Advanced — Multi-Dependency Services Only)

- **Circuit breaker (`Closed -> Open -> Half-Open`):** Track consecutive dependency failures using monotonic clocks (`time.monotonic()`, never `datetime.utcnow()`). When failures cross threshold, trip `Open` and immediately raise `UpstreamUnavailableError` for a cooldown window before allowing one probe request (`Half-Open`).
- **Bulkhead:** Give each downstream service its own `httpx.Limits(max_connections=..., max_keepalive_connections=...)` or `asyncio.Semaphore` so one slow partner cannot consume all worker slots.
- **Graceful degradation:** Prefer returning stale cached read data (with staleness indicator) or queueing non-critical side effects over cascading 500s — **never** degrade by skipping authentication or authorization checks (always fail closed on security controls).
