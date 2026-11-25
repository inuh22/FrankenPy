# Complete CI Workflow Templates and Cross-Leg Coverage Combining

## Cross-Leg Branch Coverage Combining Pattern

When testing across multiple Python versions or OSes (`3.11`–`3.15`), collect `.coverage.*` artifacts per leg (`parallel = true`, `relative_files = true` in `pyproject.toml`), then combine and gate once in a `coverage` job:

```yaml
  coverage:
    runs-on: ubuntu-latest
    needs: [test]
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@<commit-sha>  # vX.Y.Z
        with:
          persist-credentials: false
      - uses: astral-sh/setup-uv@<commit-sha>  # vX.Y.Z
      - uses: actions/download-artifact@<commit-sha>  # vX.Y.Z
        with:
          pattern: coverage-*
          merge-multiple: true
      - run: uv sync --locked
      - run: uv run coverage combine
      - run: uv run coverage report --fail-under=85
```

## Concurrency & Timeout Hygiene

- Add top-level `concurrency:` on PR workflows to cancel superseded runs cleanly:
  ```yaml
  concurrency:
    group: ci-${{ github.workflow }}-${{ github.ref }}
    cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}
  ```
- Set `timeout-minutes: 15` on every job so hung tests never burn 6-hour runner quotas.
- Always quote every Python version string (`'3.11'`, `'3.12'`, `'3.13'`, `'3.14'`, `'3.15'`).
