# Scanning Workflows, SBOMs, and Provenance Attestations

> Adapted from `paldom_python-skills/skills/python-supply-chain/references/scanning-and-provenance.md` (MIT License, Copyright Paldom).

## Action Pinning Rule

Every `uses:` below uses `owner/action@<commit-sha>  # vX.Y.Z` as a placeholder. Resolve the 40-character commit SHA before committing:

```bash
gh api "repos/<owner>/<action-repo>/commits/<tag>" --jq .sha
```

See [python-ci-github-actions](../../../07-tooling-and-packaging/python-ci-github-actions/SKILL.md) for repo-wide SHA-pinning policy and `zizmor` auditing.

## Secret Scanning & Push Protection

```bash
gh api -X PATCH "repos/{owner}/{repo}" --input - <<'EOF'
{ "security_and_analysis": {
    "secret_scanning": { "status": "enabled" },
    "secret_scanning_push_protection": { "status": "enabled" } } }
EOF

gh api "repos/{owner}/{repo}" --jq .security_and_analysis
```

Push protection blocks high-confidence provider secrets before they enter git history, but it does not catch generic high-entropy secrets. Pair it with a CI backstop.

## CI Secret-Scan Backstop (`gitleaks` / `trufflehog`)

```yaml
# .github/workflows/secret-scan.yml
name: secret-scan
on: [push, pull_request]
permissions: {}
jobs:
  gitleaks:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@<commit-sha>          # vX.Y.Z
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: gitleaks/gitleaks-action@<commit-sha>  # vX.Y.Z
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
          GITLEAKS_LICENSE: ${{ secrets.GITLEAKS_LICENSE }}   # required for org repos
```

For verified live-credential detection with lower false positives, consider `trufflehog git file://. --since-commit <base> --results=verified --fail`.

If a secret leaks, follow the **rotate-first incident playbook** in [python-secrets-and-config-security](../../python-secrets-and-config-security/SKILL.md): revoke/rotate immediately before rewriting git history.

## CodeQL

Prefer GitHub's default setup for pure-Python repos:

```bash
gh api -X PATCH "repos/{owner}/{repo}/code-scanning/default-setup" -f state=configured
```

Use an advanced workflow when scanning both Python and GitHub Actions workflow files:

```yaml
# .github/workflows/codeql.yml
name: codeql
on:
  push: { branches: [main] }
  pull_request: { branches: [main] }
  schedule: [{ cron: "0 4 * * 1" }]
permissions: {}
jobs:
  analyze:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    strategy:
      matrix:
        language: [python, actions]
    steps:
      - uses: actions/checkout@<commit-sha>                 # vX.Y.Z
        with:
          persist-credentials: false
      - uses: github/codeql-action/init@<commit-sha>        # vX.Y.Z
        with:
          languages: ${{ matrix.language }}
      - uses: github/codeql-action/analyze@<commit-sha>     # vX.Y.Z
```

## Lockfile `pip-audit` Workflow (PR + Scheduled)

Notice the **hyphenated** standalone PyPA binary `pip-audit` (not `pip audit`, which does not exist). Run on `pull_request` (when lockfiles change) as well as on a weekly schedule so newly introduced CVEs block PRs before merge:

```yaml
# .github/workflows/dep-audit.yml
name: dep-audit
on:
  pull_request:
    paths: ["pyproject.toml", "uv.lock", "pylock.toml", "requirements*.txt"]
  schedule: [{ cron: "0 5 * * 1" }]
  workflow_dispatch:
permissions: {}
jobs:
  pip-audit:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@<commit-sha>          # vX.Y.Z
        with:
          persist-credentials: false
      - uses: astral-sh/setup-uv@<commit-sha>        # vX.Y.Z
      - run: uv export --locked --format requirements-txt --no-emit-project -o audit-req.txt
      - run: uvx --from pip-audit==2.10.1 pip-audit -r audit-req.txt --no-deps
        # ==2.10.1 is an example pin — substitute the current verified PyPI release
```

## Container Image Scanning (Trivy / Grype) & OCI Provenance Attestation

For containerized web services, pin base images by `@sha256:...` digest, scan
built images for OS and Python CVEs (ignoring unfixed noise if desired), and
attest pushed OCI image digests:

```yaml
# Scan a locally built image with Trivy (or substitute anchore/scan-action for Grype)
  - uses: aquasecurity/trivy-action@<commit-sha>  # vX.Y.Z
    with:
      image-ref: "myapp:${{ github.sha }}"
      format: "sarif"
      output: "trivy-results.sarif"
      severity: "HIGH,CRITICAL"
      ignore-unfixed: true
      exit-code: "1"
  - uses: actions/attest@<commit-sha>             # vX.Y.Z
    with:
      subject-name: "ghcr.io/${{ github.repository }}"
      subject-digest: "${{ steps.build.outputs.digest }}"
      push-to-registry: true
```

## OpenSSF Scorecard

```yaml
# .github/workflows/scorecard.yml
name: scorecard
on:
  schedule: [{ cron: "30 2 * * 1" }]
  push: { branches: [main] }
permissions: {}
jobs:
  analysis:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
      id-token: write
    steps:
      - uses: actions/checkout@<commit-sha>            # vX.Y.Z
        with:
          persist-credentials: false
      - uses: ossf/scorecard-action@<commit-sha>       # vX.Y.Z
        with:
          results_file: results.sarif
          results_format: sarif
          publish_results: true
      - uses: github/codeql-action/upload-sarif@<commit-sha>   # vX.Y.Z
        with:
          sarif_file: results.sarif
```

Frame Scorecard as a heuristic posture dashboard, not a hard PR gate.

## SBOM Generation

| Path | Output | Use when |
|---|---|---|
| `gh api "repos/{owner}/{repo}/dependency-graph/sbom" --jq .sbom` | SPDX JSON | Compliance requests repo dependency inventory |
| `cyclonedx-py` from exported lockfile | CycloneDX JSON | Shipping an SBOM alongside wheels |
| `syft` | SPDX / CycloneDX | Container images or polyglot repos |

```bash
tmp_sbom="$(mktemp)"
trap 'rm -f -- "$tmp_sbom"' EXIT
uv export --locked --format requirements-txt --no-emit-project -o "$tmp_sbom"
uvx --from cyclonedx-bom==7.3.1 cyclonedx-py requirements "$tmp_sbom" -o sbom.cdx.json
# ==7.3.1 is an example pin — substitute the current verified PyPI release
```

## Release Attestations & Consumer Verification

Pair build provenance with [python-release-pipeline](../../../../extensions/python-release-pipeline/SKILL.md):

```yaml
permissions:
  contents: read
  id-token: write
  attestations: write
steps:
  - uses: actions/attest-build-provenance@<commit-sha>   # vX.Y.Z
    with:
      subject-path: "dist/*"
  # Prefer consolidated actions/attest (replaces deprecated actions/attest-sbom):
  - uses: actions/attest@<commit-sha>                    # vX.Y.Z
    with:
      subject-path: "dist/*"
      sbom-path: "sbom.cdx.json"
```

Always document consumer verification in release notes / `README.md`:

```bash
gh attestation verify dist/pkg-1.0.0-py3-none-any.whl --repo OWNER/REPO
```

Attestations prove *where and how* an artifact was built, not that the build pipeline itself was uncompromised — pipeline hardening (`permissions: {}`, SHA pinning, rulesets, isolated release builds) is what gives attestations meaning.
