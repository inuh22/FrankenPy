# Contributing to FrankenPy

Thank you for helping improve FrankenPy. Because this repository ships
security-sensitive engineering guidance, read-only helper scripts, and a
documented **MIT + Apache-2.0** licensing structure, please follow the
guidelines below before opening a pull request.

## Principles

1. **Preserve the 41-skill non-overlapping architecture:** Before proposing a new
   skill, check whether the guidance belongs in an existing Core skill
   (`skills/01-*`–`08-*`), Native Extensions (`native-extensions/`), or
   Optional Extensions (`extensions/`).
2. **Security-first defaults:** Every code example must use secure defaults
   (e.g., parameterized SQL, `Path.is_relative_to`, `shell=False` with `"--"`,
   streaming size limits, `follow_redirects=False`, constant-time secret
   comparisons) and respect Policy B and Policy C described in
   [README.md](README.md).
3. **Modern Python 3.11+ baseline:** All Python code blocks and helper scripts
   must be valid Python **3.11+** syntax. Label version-gated features
   explicitly (`3.12+`, `3.13+`, `3.14+`, `3.15+`).
4. **Strict read-only helper scripts:** Bundled `scripts/*.py` verification
   scripts must never modify target repositories, execute `shell=True`, or make
   hidden network calls.
5. **Honor [GUARDRAILS.md](GUARDRAILS.md):** Keep changes focused, avoid
   unrelated formatting churn, and never commit secrets, `.env` files, or local
   personal paths.

## Licensing & Attribution Rules

FrankenPy uses the **MIT License** as its primary license alongside **41
explicitly documented Apache-2.0 files** (enumerated in [NOTICE](NOTICE) and
[SOURCES.md](SOURCES.md)).

- **Original contributions** to MIT-licensed files are licensed under the root
  [LICENSE](LICENSE) (MIT).
- **Changes to any of the 41 Apache-2.0 files** must preserve their
  `SPDX-License-Identifier: Apache-2.0` header/footer and record prominent
  modification notices per Apache-2.0 Section 4(b) in the file and in
  [SOURCES.md](SOURCES.md).
- **Never copy third-party content** without verifying its license compatibility,
  preserving exact upstream copyright notices and license texts in
  [NOTICE](NOTICE) and [SOURCES.md](SOURCES.md), and never inventing copyright
  years or ownership claims.
- Do not add `Apache-2.0 §4 Modification Notice` wording to MIT-classified
  files.

## Skill Authoring Checklist

When adding or editing a skill (`SKILL.md` or `references/*.md`):

- [ ] YAML frontmatter contains `name` (matching the parent directory name) and
      a clear trigger-oriented `description`.
- [ ] All internal Markdown links resolve to existing files in the repository.
- [ ] All fenced `python` code blocks parse cleanly on Python 3.11+ AST.
- [ ] Security-sensitive code examples (SSRF, archive extraction, auth, SQL,
      subprocess, logging/redaction) have focused regression tests in `tests/`.
- [ ] CLI invocations documented in Markdown match the live `--help` interface
      of the referenced script.

## Local Verification Before Opening a PR

Run the standard-library test suite (no third-party dependencies required):

```bash
python3 -B -m unittest discover -s tests -v
```

For helper scripts, verify `--help` and read-only behavior against temporary
fixtures rather than mutating live projects.

## Reporting Security Issues

Do **not** open a public issue or PR for security vulnerabilities. Follow the
private reporting instructions in [SECURITY.md](SECURITY.md).
