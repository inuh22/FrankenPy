# Cloud Secret Managers, CI OIDC Federation, Zero-Downtime Rotation, and Leak IR

## Eliminating Static CI Credentials with OIDC

Replace long-lived cloud access keys (`AWS_SECRET_ACCESS_KEY`, `PYPI_API_TOKEN`) in GitHub Actions with short-lived OIDC federation:

```yaml
permissions: {}
jobs:
  deploy:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: actions/checkout@<commit-sha>  # vX.Y.Z
        with:
          persist-credentials: false
      - uses: aws-actions/configure-aws-credentials@<commit-sha>  # vX.Y.Z
        with:
          role-to-assume: arn:aws:iam::123456789012:role/github-deploy
          aws-region: us-east-1
```

When passing any secret into a `run:` step, bind it via `env:` and reference the shell variable double-quoted (`"$MY_SECRET"`) — **never** interpolate `${{ secrets.* }}` directly into a shell command string and **never** echo secrets.

## Runtime Secret Retrieval (Vault / Cloud KMS / Secrets Manager)

- Authenticate workloads via platform identity (Kubernetes ServiceAccount JWT / AWS IRSA / GCP Workload Identity / Azure Managed Identity), not static root tokens.
- Cache secrets in memory with bounded TTL and automatic refresh on `401`/auth failure rather than hitting the secret store on every request.
- Scope IAM/Vault policies to exact secret paths and read-only operations.

## 4-Step Zero-Downtime Credential Rotation (Databases & Signing Keys)

1. **Create dual active credential:** Provision `user_v2` (or publish new public JWK `kid="2026-11"` alongside `"2026-08"`).
2. **Deploy consumers / signers:** Roll out application instances reading `user_v2` (or signing with `"2026-11"` while still verifying both kids).
3. **Drain & verify:** Wait for existing connections/tokens using `v1` to drain and confirm zero active traffic on `v1` via audit metrics.
4. **Revoke `v1`:** Drop `user_v1` / remove old JWK and verify no errors appear.

## Rotate-First Secret Leak Incident Playbook

If a real credential is committed, logged, or exposed in CI output:
1. **Revoke and rotate FIRST** — assume immediate compromise the moment it left the trust boundary.
2. **Audit usage logs** (cloud CloudTrail / DB auth logs / API access logs) for unauthorized activity during the exposure window.
3. **Clean history only AFTER rotation** (`git filter-repo` + force-push + coordinate re-clones); never rely on history rewriting to neutralize a live secret.
4. **Prevent recurrence:** Verify GitHub Push Protection, CI `gitleaks`/`trufflehog`, and pre-commit secret scanning are enabled.
