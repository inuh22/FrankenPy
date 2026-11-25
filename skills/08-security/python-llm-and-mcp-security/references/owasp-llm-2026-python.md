# OWASP Top 10 for LLM Applications (2026 Final) — Python Controls

> Note: OWASP Top 10 for LLM Applications **2026** (published August 2026) supersedes the archived 2025 edition.

| Risk Area | Concrete Python Application Control |
|---|---|
| **Prompt Injection (Direct & Indirect)** | Separate trusted system instructions from untrusted user/retrieved content; never grant an LLM raw shell/SQL/filesystem access; treat all RAG/web/email text as untrusted data. |
| **Sensitive Information Disclosure** | Redact PII/secrets before prompt assembly and before returning model outputs; enforce per-tenant authorization filters **before** vector-DB retrieval (never filter only in the prompt). |
| **Supply Chain (Models, Weights & Plugins)** | Pin model versions/digests, load weights with **`safetensors`** (never untrusted `pickle` / `torch.load(..., weights_only=False)`), and verify third-party MCP/tool packages via [python-supply-chain-security](../../python-supply-chain-security/SKILL.md). |
| **Data & Model Poisoning** | Validate ingestion pipelines, track provenance of RAG corpora, sign training/eval datasets, and monitor eval regressions. |
| **Improper Output Handling** | Treat LLM output as untrusted user input: validate against strict Pydantic v2 schemas, parameterize SQL, HTML-escape/sanitize with `nh3`, and never pass model output to `eval()`, `exec()`, or `shell=True`. |
| **Excessive Agency** | Enforce least-privilege tool allowlists, explicit Pydantic argument schemas (`extra="forbid"`), per-action authorization checks, and human-in-the-loop approval for state-changing or financial actions. |
| **System Prompt Leakage** | Never embed secrets, API keys, or authorization logic inside system prompts; enforce security rules in deterministic Python code outside the model. |
| **Vector & Embedding Weaknesses** | Bind tenant ACL metadata to every vector chunk and enforce `WHERE tenant_id = :tid` at query time; sanitize ingested documents against indirect injection payloads. |
| **Misinformation** | Ground high-stakes answers in verified retrieval sources with citations and programmatic schema/fact checks; avoid autonomous irreversible decisions without verification. |
| **Unbounded Consumption** | Enforce strict `max_tokens`, per-user token/cost budgets, request concurrency semaphores, wall-clock timeouts, and input length caps before calling model APIs. |

## Hardened Python Tool-Execution Wrapper

```python
from collections.abc import Callable
from pydantic import BaseModel, ConfigDict

class ToolPolicyError(PermissionError):
    pass

class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, tuple[type[BaseModel], Callable[..., object], bool]] = {}

    def register(
        self,
        name: str,
        schema: type[BaseModel],
        handler: Callable[..., object],
        *,
        requires_approval: bool = False,
    ) -> None:
        self._tools[name] = (schema, handler, requires_approval)

    def invoke(
        self,
        name: str,
        raw_args: dict,
        *,
        allowed_tools: frozenset[str],
        human_approved: bool = False,
    ) -> object:
        if name not in allowed_tools or name not in self._tools:
            raise ToolPolicyError(f"Tool not permitted: {name}")
        schema, handler, requires_approval = self._tools[name]
        if requires_approval and not human_approved:
            raise ToolPolicyError(f"Tool {name} requires explicit human approval")
        validated = schema.model_validate(raw_args)
        return handler(validated)
```
