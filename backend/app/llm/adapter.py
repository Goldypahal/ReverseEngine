import asyncio
import json
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from app.config import settings


# USD per 1M tokens (input, output)
MODEL_PRICING_USD_PER_MTOK: dict[str, tuple[float, float]] = {
    "claude-sonnet-5-5": (3.0, 15.0),
    "claude-sonnet-4-20250514": (3.0, 15.0),
    "claude-3-7-sonnet-latest": (3.0, 15.0),
    "claude-3-5-haiku-latest": (0.8, 4.0),
    "claude-opus-4-20250514": (15.0, 75.0),
    "nvidia/nemotron-3-ultra-550b-a55b": (1.0, 3.0),
    "mock-re-1": (0.0, 0.0),
}


@dataclass
class ToolCall:
    id: str
    name: str
    input: dict[str, Any]


@dataclass
class LLMResponse:
    text: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    latency_ms: int = 0
    provider: str = "mock"
    model: str = "mock-re-1"


def estimate_cost_usd(model: str, input_tokens: int, output_tokens: int) -> float:
    in_price, out_price = MODEL_PRICING_USD_PER_MTOK.get(model, (3.0, 15.0))
    return round((input_tokens * in_price + output_tokens * out_price) / 1_000_000, 6)


class LLMAdapter(ABC):
    """Provider adapter interface (LI-01, FR-17)."""

    @abstractmethod
    async def send(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        system_prompt: str = "",
    ) -> LLMResponse:
        ...


class ClaudeAdapter(LLMAdapter):
    """Default Anthropic Claude API adapter with tool use and retry backoff (LI-02, NFR-07)."""

    def __init__(self, api_key: str | None = None, model: str | None = None):
        self.api_key = api_key or settings.anthropic_api_key
        if not self.api_key:
            raise RuntimeError("ANTHROPIC_API_KEY is required when using ClaudeAdapter")
        self.model = model or settings.claude_model

    async def send(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        system_prompt: str = "",
    ) -> LLMResponse:
        import anthropic

        client = anthropic.AsyncAnthropic(api_key=self.api_key)
        last_err: Exception | None = None
        for attempt in range(5):  # NFR-07: max 5 tries with exponential backoff
            start = time.perf_counter()
            try:
                resp = await client.messages.create(
                    model=self.model,
                    max_tokens=2048,
                    system=system_prompt,
                    messages=messages,
                    tools=tools,
                )
                latency_ms = int((time.perf_counter() - start) * 1000)
                text_parts = []
                tool_calls = []
                for block in resp.content:
                    if block.type == "text":
                        text_parts.append(block.text)
                    elif block.type == "tool_use":
                        tool_calls.append(
                            ToolCall(id=block.id, name=block.name, input=dict(block.input))
                        )
                in_tok = resp.usage.input_tokens
                out_tok = resp.usage.output_tokens
                return LLMResponse(
                    text="\n".join(text_parts),
                    tool_calls=tool_calls,
                    input_tokens=in_tok,
                    output_tokens=out_tok,
                    cost_usd=estimate_cost_usd(self.model, in_tok, out_tok),
                    latency_ms=latency_ms,
                    provider="claude",
                    model=self.model,
                )
            except Exception as exc:
                last_err = exc
                status_code = getattr(exc, "status_code", None)
                if status_code is not None and 400 <= int(status_code) < 500 and int(status_code) != 429:
                    raise RuntimeError(f"Claude API client error ({status_code}): {exc}") from exc
                if attempt < 4:
                    await asyncio.sleep(0.5 * (2**attempt))
        raise RuntimeError(f"Claude API failed after 5 attempts: {last_err}")


class NvidiaAdapter(LLMAdapter):
    """NVIDIA NIM OpenAI-compatible adapter (Nemotron 3 Ultra) with tool use and retry backoff (FR-17, NFR-07)."""

    def __init__(self, api_key: str | None = None, model: str | None = None, base_url: str | None = None):
        self.api_key = api_key or settings.nvidia_api_key
        if not self.api_key:
            raise RuntimeError("NVIDIA_API_KEY is required when using NvidiaAdapter")
        self.model = model or settings.nvidia_model
        self.base_url = (base_url or settings.nvidia_base_url).rstrip("/")

    async def send(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        system_prompt: str = "",
    ) -> LLMResponse:
        import httpx

        oai_messages: list[dict[str, Any]] = []
        if system_prompt:
            oai_messages.append({"role": "system", "content": system_prompt})
        for m in messages:
            content = m.get("content", "")
            oai_messages.append({"role": m.get("role", "user"), "content": content if isinstance(content, str) else json.dumps(content)})

        oai_tools = [
            {
                "type": "function",
                "function": {
                    "name": t["name"],
                    "description": t.get("description", ""),
                    "parameters": t.get("input_schema", {"type": "object", "properties": {}}),
                },
            }
            for t in tools
        ]

        payload: dict[str, Any] = {
            "model": self.model,
            "messages": oai_messages,
            "max_tokens": 2048,
            "temperature": 0.2,
        }
        if oai_tools:
            payload["tools"] = oai_tools
            payload["tool_choice"] = "auto"

        headers = {"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"}
        last_err: Exception | None = None
        for attempt in range(5):
            start = time.perf_counter()
            try:
                async with httpx.AsyncClient(timeout=60.0) as client:
                    resp = await client.post(f"{self.base_url}/chat/completions", headers=headers, json=payload)
                    resp.raise_for_status()
                    data = resp.json()
                latency_ms = int((time.perf_counter() - start) * 1000)
                choice = data["choices"][0]["message"]
                text = choice.get("content") or ""
                tool_calls: list[ToolCall] = []
                for tc in choice.get("tool_calls") or []:
                    fn = tc.get("function", {})
                    raw_args = fn.get("arguments", "{}")
                    try:
                        parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
                    except Exception:
                        parsed_args = {}
                    tool_calls.append(ToolCall(id=tc.get("id", "nv_tc"), name=fn.get("name", ""), input=parsed_args))
                usage = data.get("usage") or {}
                in_tok = int(usage.get("prompt_tokens", 0))
                out_tok = int(usage.get("completion_tokens", 0))
                return LLMResponse(
                    text=text,
                    tool_calls=tool_calls,
                    input_tokens=in_tok,
                    output_tokens=out_tok,
                    cost_usd=estimate_cost_usd(self.model, in_tok, out_tok),
                    latency_ms=latency_ms,
                    provider="nvidia",
                    model=self.model,
                )
            except Exception as exc:
                last_err = exc
                resp_obj = getattr(exc, "response", None)
                status_code = getattr(resp_obj, "status_code", None)
                if status_code is not None and 400 <= int(status_code) < 500 and int(status_code) != 429:
                    raise RuntimeError(f"NVIDIA NIM API client error ({status_code}): {exc}") from exc
                if attempt < 4:
                    await asyncio.sleep(0.5 * (2**attempt))
        raise RuntimeError(f"NVIDIA NIM API failed after 5 attempts: {last_err}")


class MockLLMAdapter(LLMAdapter):
    """Deterministic unit-test-only LLM adapter using structured record_reasoning tool calls."""

    async def send(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        system_prompt: str = "",
    ) -> LLMResponse:
        start = time.perf_counter()
        first_user = ""
        for m in messages:
            if m.get("role") == "user":
                content = m.get("content", "")
                first_user = content if isinstance(content, str) else json.dumps(content)
                break

        tool_names = {t["name"] for t in tools}
        lower = first_user.lower()

        step_count = 0
        if "completed_probes:" in lower:
            try:
                part = lower.split("completed_probes:")[1].split("\n")[0].strip()
                step_count = int(part)
            except ValueError:
                step_count = 0

        chosen_tool = None
        chosen_input: dict[str, Any] = {}
        reasoning_input: dict[str, Any] = {
            "hypothesis": "Investigating target structure based on available evidence.",
            "confirm_criteria": "Consistent structural pattern observed.",
            "refute_criteria": "Contradictory or unparseable output.",
            "plain_explanation": "Running next diagnostic probe.",
            "goal_satisfied": False,
        }

        if "file_format__hex_view" in tool_names:
            if step_count == 0:
                chosen_tool = "file_format__hex_view"
                chosen_input = {"offset": 0, "length": 128}
                reasoning_input.update(
                    {
                        "hypothesis": "The file begins with a fixed magic header and metadata fields.",
                        "confirm_criteria": "Repeated magic bytes or structured header in first 16 bytes.",
                        "refute_criteria": "Uniformly random bytes with no header structure.",
                        "plain_explanation": "Inspecting the first 128 bytes in hex to identify magic bytes and header layout.",
                    }
                )
            elif step_count == 1 and "file_format__diff_samples" in tool_names:
                chosen_tool = "file_format__diff_samples"
                chosen_input = {"max_bytes": 64}
                reasoning_input.update(
                    {
                        "hypothesis": "Bytes 0-7 are constant magic/version header across samples while payload length varies.",
                        "confirm_criteria": "Constant prefix bytes across multiple samples.",
                        "refute_criteria": "All bytes differ at offset 0.",
                        "plain_explanation": "Comparing uploaded sample files to separate fixed header fields from variable data.",
                    }
                )
            elif step_count == 2 and "file_format__entropy_map" in tool_names:
                chosen_tool = "file_format__entropy_map"
                chosen_input = {"chunk_size": 64}
                reasoning_input.update(
                    {
                        "hypothesis": "The payload consists of structured records rather than encrypted data.",
                        "confirm_criteria": "Entropy below 7.5 bits/byte in header and record regions.",
                        "refute_criteria": "Entropy near 8.0 throughout the entire file.",
                        "plain_explanation": "Measuring byte entropy across chunks to detect compression or encryption.",
                        "finding_statement": "Target uses a structured binary format with a fixed header followed by length-prefixed records.",
                        "finding_confidence": 0.78,
                    }
                )
            elif step_count == 3 and "file_format__structure_template" in tool_names:
                chosen_tool = "file_format__structure_template"
                chosen_input = {"header_size": 8, "has_crc32": True}
                reasoning_input.update(
                    {
                        "hypothesis": "Records are length-prefixed and followed by a trailing CRC32 checksum.",
                        "confirm_criteria": "Template parses all records and CRC32 matches.",
                        "refute_criteria": "Length fields exceed file bounds or CRC32 mismatches.",
                        "plain_explanation": "Testing a length-prefixed record + CRC32 structure template against the target.",
                        "finding_statement": "Confirmed header, length-prefixed records, and trailing CRC32 checksum across samples.",
                        "finding_confidence": 0.92,
                    }
                )
            else:
                reasoning_input["goal_satisfied"] = True
        elif "web_api__har_import" in tool_names:
            if step_count == 0:
                chosen_tool = "web_api__har_import"
                chosen_input = {}
                reasoning_input.update(
                    {
                        "hypothesis": "The HAR capture contains REST API endpoints with JSON payloads.",
                        "confirm_criteria": "Valid HAR entries with HTTP methods, URLs, and status codes.",
                        "refute_criteria": "No HTTP entries found in target.",
                        "plain_explanation": "Importing HAR capture to inventory all observed API endpoints.",
                    }
                )
            elif step_count == 1 and "web_api__endpoint_inventory" in tool_names:
                chosen_tool = "web_api__endpoint_inventory"
                chosen_input = {}
                reasoning_input.update(
                    {
                        "hypothesis": "Endpoints follow resource-based REST conventions with consistent auth headers.",
                        "confirm_criteria": "Grouped endpoints with clear path parameters and methods.",
                        "refute_criteria": "Opaque single-endpoint RPC with no path structure.",
                        "plain_explanation": "Building an endpoint inventory with methods, auth schemes, and status codes.",
                        "finding_statement": "Identified REST API endpoints and authentication headers from HAR traffic.",
                        "finding_confidence": 0.85,
                    }
                )
            elif step_count == 2 and "web_api__schema_inference" in tool_names:
                chosen_tool = "web_api__schema_inference"
                chosen_input = {"title": "Inferred API"}
                reasoning_input.update(
                    {
                        "hypothesis": "Request and response bodies can be generalized into an OpenAPI 3.0 schema.",
                        "confirm_criteria": "OpenAPI spec generated covering all observed endpoints.",
                        "refute_criteria": "Malformed or unparseable payloads.",
                        "plain_explanation": "Inferring an OpenAPI 3.0 specification from captured request/response bodies.",
                        "finding_statement": "Generated OpenAPI 3.0 specification covering all observed endpoints.",
                        "finding_confidence": 0.91,
                    }
                )
            else:
                reasoning_input["goal_satisfied"] = True

        calls = [ToolCall(id=f"mock_reason_{step_count}", name="record_reasoning", input=reasoning_input)]
        if chosen_tool and not reasoning_input["goal_satisfied"]:
            calls.append(ToolCall(id=f"mock_call_{step_count}", name=chosen_tool, input=chosen_input))

        latency_ms = max(1, int((time.perf_counter() - start) * 1000))
        return LLMResponse(
            text="",
            tool_calls=calls,
            input_tokens=320,
            output_tokens=140,
            cost_usd=0.00306,
            latency_ms=latency_ms,
            provider="mock",
            model="mock-re-1",
        )


def get_llm_adapter(provider: str | None = None) -> LLMAdapter:
    """Return configured LLM adapter. Never silently falls back to mock."""
    prov = (provider or settings.llm_provider).lower()
    if prov == "claude":
        if not settings.anthropic_api_key:
            raise RuntimeError("LLM_PROVIDER=claude requires ANTHROPIC_API_KEY; refusing silent fallback")
        return ClaudeAdapter()
    if prov == "nvidia":
        if not settings.nvidia_api_key:
            raise RuntimeError("LLM_PROVIDER=nvidia requires NVIDIA_API_KEY; refusing silent fallback")
        return NvidiaAdapter()
    if prov == "mock":
        return MockLLMAdapter()
    raise RuntimeError(f"Unsupported LLM_PROVIDER: {prov}")
