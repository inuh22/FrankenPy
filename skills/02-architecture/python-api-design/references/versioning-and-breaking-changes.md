# API Versioning, Deprecation Headers, and Breaking-Change Checklist

## Safe vs Breaking API Changes

| Safe (Non-Breaking) | Breaking (Requires Major Version or Migration Window) |
|---|---|
| Adding a new optional request field with a default | Adding a new **required** request field |
| Adding a new optional response field | Removing or renaming a response field |
| Adding a new endpoint or optional query param | Changing a field's JSON type or format (e.g., `int` → `str`) |
| Relaxing a validation constraint (e.g., larger max length) | Tightening validation on existing fields or removing enum values |
| Adding a new non-breaking enum value (if clients handle unknown) | Changing HTTP status code semantics or error `type` URIs |

## Versioning & Deprecation Lifecycle

1. Prefix major versions in the path: `/api/v1/...`, `/api/v2/...`.
2. When deprecating `/api/v1/orders`, emit standard HTTP headers on every response:
   - `Deprecation: @1767225600` (RFC 9745 Structured Field Date item: `@<epoch>` only — bare integers without `@` are invalid)
   - `Sunset: Wed, 01 Jul 2026 00:00:00 GMT` (RFC 8594 HTTP-date)
   - `Link: <https://docs.example.com/migrations/orders-v2>; rel="sunset"`
3. Monitor traffic on deprecated routes via structured metrics before removing them.

## CI Contract Diffing

Export the OpenAPI 3.1 schema in CI and diff against `main` (e.g., `oasdiff breaking base.json head.json`) so accidental breaking changes fail the PR before merge.
