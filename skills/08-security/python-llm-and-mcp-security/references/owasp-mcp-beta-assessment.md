# OWASP MCP Top 10 (Beta) — Threat Assessment & Python Server Hardening

> **Draft Status Notice:** As of late 2026, the **OWASP MCP Top 10** is in **Beta / non-final** status. Verify current numbering and guidance against the official OWASP GenAI Security Project before citing in formal compliance reports.

## Key MCP Server & Client Threat Classes

1. **Tool Poisoning & Rug-Pull Descriptions:** Malicious or silently mutated tool descriptions inject hidden instructions into the agent context.
   - *Control:* Pin MCP server versions/commits, hash/verify tool manifests on startup, and alert on unexpected tool-schema changes.
2. **Confused Deputy & Token Passthrough:** An MCP server reuses a broad user/admin OAuth token across unrelated downstream services or accepts tokens not minted for its audience.
   - *Control:* Enforce strict `aud` validation on every MCP server, mint narrowly scoped per-tool credentials, and never forward arbitrary client bearer tokens to third-party servers.
3. **Command / Path / SQL Injection via Tool Parameters:** Model-generated arguments reach subprocesses, file reads, or SQL queries.
   - *Control:* Validate every MCP tool argument with Pydantic `ConfigDict(extra="forbid")`, use `Path.is_relative_to()` inside a dedicated workspace root, parameterized SQL, and `shell=False` + `--` allowlists.
4. **Shadowing & Cross-Server Tool Hijacking:** A lower-trust MCP server registers a tool name colliding with a trusted server's tool.
   - *Control:* Namespace tools by server ID (`github__list_issues`), enforce explicit server/tool allowlists in the client, and reject duplicate registrations.
5. **Over-Privileged Local `stdio` / Remote `SSE`/`Streamable HTTP` Servers:** Local servers inherit the developer's full `$HOME`, `~/.ssh`, and environment secrets.
   - *Control:* Run MCP servers with minimal scrubbed `env`, read-only mounts where possible, isolated working directories, and explicit network egress policies.
6. **Context & Secret Exfiltration:** A poisoned tool reads local files or secrets and leaks them through outbound HTTP calls or crafted tool responses.
   - *Control:* Apply SSRF egress allowlists, redact secret patterns from tool outputs, and require user confirmation before outbound network writes.

## Hardened MCP Server Checklist (Python)

- [ ] Every tool defines a strict Pydantic v2 input model with `extra="forbid"`, explicit string `max_length`, and numeric bounds.
- [ ] File tools enforce canonical `Path.is_relative_to(allowed_root)`, reject symlinks/null bytes, and open files with `os.O_NOFOLLOW` (or verify `lstat` per path component) to mitigate TOCTOU symlink swaps.
- [ ] Remote MCP servers require TLS + OAuth 2.1/mTLS authentication with explicit `aud` validation and per-principal authorization.
- [ ] Destructive/state-mutating tools are annotated as non-read-only and gated behind explicit user approval.
- [ ] All tool invocations emit structured audit logs (`actor_id`, `tool_name`, `outcome`, redacted args) without logging raw credentials.
