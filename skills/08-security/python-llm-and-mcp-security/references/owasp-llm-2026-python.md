# OWASP Top 10 for LLM Applications (2026 Final) — Python Controls

> Note: OWASP Top 10 for LLM Applications **2026** (Final, published August 2026) supersedes the archived 2025 edition. Table order and naming below match `SKILL.md`.

| ID | Risk Area (2026 Final Order) | Concrete Python Application Control |
|---|---|---|
| **LLM01:2026** | **Prompt Injection (Direct & Indirect)** | Separate trusted system instructions from untrusted user/retrieved content; never grant an LLM raw shell/SQL/filesystem access; treat all RAG/web/email text as untrusted data. |
| **LLM02:2026** | **Sensitive Information Disclosure** | Redact PII/secrets before prompt assembly and before returning model outputs; enforce per-tenant authorization filters **before** vector-DB retrieval (never filter only in the prompt). |
| **LLM03:2026** | **Excessive Agency** | Enforce least-privilege tool allowlists, explicit Pydantic argument schemas (`ConfigDict(extra="forbid")`), per-action authorization checks, and human-in-the-loop approval for state-changing or financial actions. |
| **LLM04:2026** | **Supply Chain (Models, Weights & Plugins)** | Pin model versions/digests, load weights with **`safetensors`** (never untrusted `pickle` / `torch.load(..., weights_only=False)`), and verify third-party MCP/tool packages via [python-supply-chain-security](../../python-supply-chain-security/SKILL.md). |
| **LLM05:2026** | **Data & Model Poisoning** | Validate ingestion pipelines, track provenance of RAG corpora, sign training/eval datasets, and monitor eval regressions. |
| **LLM06:2026** | **Unbounded Consumption** | Enforce strict `max_tokens`, per-user token/cost budgets, hard `max_steps` caps on agentic loops, request concurrency semaphores, wall-clock timeouts, and input length caps before calling model APIs. |
| **LLM07:2026** | **Misinformation** | Ground high-stakes answers in verified retrieval sources with citations and programmatic schema/fact checks; avoid autonomous irreversible decisions without verification. |
| **LLM08:2026** | **Hidden Context Exposure** | Never embed secrets, API keys, cross-tenant RAG policies, or authorization logic inside system prompts or hidden context; enforce security rules in deterministic Python code outside the model. |
| **LLM09:2026** | **Vector & Embedding Weaknesses** | Bind tenant ACL metadata to every vector chunk and enforce `WHERE tenant_id = :tid` at query time; sanitize ingested documents against indirect injection payloads. |
| **LLM10:2026** | **Improper Output Handling** | Treat LLM output as untrusted user input: validate against strict Pydantic v2 schemas, parameterize SQL, HTML-escape/sanitize with `nh3`, and never pass model output to `eval()`, `exec()`, or `shell=True`. |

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
        if schema.model_config.get("extra") != "forbid":
            raise ValueError(f"Tool schema {schema.__name__} must set ConfigDict(extra='forbid')")
        self._tools[name] = (schema, handler, requires_approval)

    def invoke(
        self,
        name: str,
        raw_args: dict[str, object],
        *,
        authenticated_tenant_id: str,
        allowed_tools: frozenset[str],
        remaining_steps: int,
        human_approved: bool = False,
    ) -> object:
        if remaining_steps <= 0:
            raise ToolPolicyError("Agent loop exceeded maximum step budget")
        if name not in allowed_tools or name not in self._tools:
            raise ToolPolicyError(f"Tool not permitted: {name}")
        schema, handler, requires_approval = self._tools[name]
        if requires_approval and not human_approved:
            raise ToolPolicyError(f"Tool {name} requires explicit human approval")
        validated = schema.model_validate(raw_args)
        # Always pass host-authenticated tenant_id explicitly; never read tenant scope from raw_args.
        return handler(validated, tenant_id=authenticated_tenant_id)
```
