import asyncio
import json
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from app.config import settings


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
    # Approximate Claude Sonnet pricing ($3/MTok input, $15/MTok output)
    return round((input_tokens * 3.0 + output_tokens * 15.0) / 1_000_000, 6)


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
                if attempt < 4:
                    await asyncio.sleep(0.5 * (2**attempt))
        raise RuntimeError(f"Claude API failed after 5 attempts: {last_err}")


class MockLLMAdapter(LLMAdapter):
    """Deterministic offline LLM adapter for local dev and acceptance tests."""

    async def send(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        system_prompt: str = "",
    ) -> LLMResponse:
        start = time.perf_counter()
        last_user = ""
        for m in reversed(messages):
            if m.get("role") == "user":
                content = m.get("content", "")
                last_user = content if isinstance(content, str) else json.dumps(content)
                break

        tool_names = {t["name"] for t in tools}
        lower = last_user.lower()

        # Detect which step we are on from state summary
        step_count = 0
        if "completed_probes:" in lower:
            try:
                part = lower.split("completed_probes:")[1].split("\n")[0].strip()
                step_count = int(part)
            except ValueError:
                step_count = 0

        # Choose probe sequence based on available tools & target type
        chosen_tool = None
        chosen_input: dict[str, Any] = {}
        hypothesis = ""
        confirm_criteria = ""
        refute_criteria = ""
        plain_explanation = ""
        finding_statement = None
        finding_confidence = 0.0

        if "file_format__hex_view" in tool_names:
            if step_count == 0:
                chosen_tool = "file_format__hex_view"
                chosen_input = {"offset": 0, "length": 128}
                hypothesis = "The file begins with a fixed magic header and metadata fields."
                confirm_criteria = "Repeated magic bytes or structured header in first 16 bytes."
                refute_criteria = "Uniformly random bytes with no header structure."
                plain_explanation = "Inspecting the first 128 bytes in hex to identify magic bytes and header layout."
            elif step_count == 1 and "file_format__diff_samples" in tool_names:
                chosen_tool = "file_format__diff_samples"
                chosen_input = {"max_bytes": 64}
                hypothesis = "Bytes 0-7 are constant magic/version header across samples while payload length varies."
                confirm_criteria = "Constant prefix bytes across multiple samples."
                refute_criteria = "All bytes differ at offset 0."
                plain_explanation = "Comparing uploaded sample files to separate fixed header fields from variable data."
            elif step_count == 2 and "file_format__entropy_map" in tool_names:
                chosen_tool = "file_format__entropy_map"
                chosen_input = {"chunk_size": 64}
                hypothesis = "The payload consists of structured records rather than encrypted data."
                confirm_criteria = "Entropy below 7.5 bits/byte in header and record regions."
                refute_criteria = "Entropy near 8.0 throughout the entire file."
                plain_explanation = "Measuring byte entropy across chunks to detect compression or encryption."
                finding_statement = "Target uses a structured binary format with a fixed header followed by length-prefixed records."
                finding_confidence = 0.78
            elif "file_format__structure_template" in tool_names:
                chosen_tool = "file_format__structure_template"
                chosen_input = {"header_size": 8, "has_crc32": True}
                hypothesis = "Records are length-prefixed and followed by a trailing CRC32 checksum."
                confirm_criteria = "Template parses all records and CRC32 matches."
                refute_criteria = "Length fields exceed file bounds or CRC32 mismatches."
                plain_explanation = "Testing a length-prefixed record + CRC32 structure template against the target."
                finding_statement = "Confirmed header, length-prefixed records, and trailing CRC32 checksum across samples."
                finding_confidence = 0.92
        elif "web_api__har_import" in tool_names:
            if step_count == 0:
                chosen_tool = "web_api__har_import"
                chosen_input = {}
                hypothesis = "The HAR capture contains REST API endpoints with JSON payloads."
                confirm_criteria = "Valid HAR entries with HTTP methods, URLs, and status codes."
                refute_criteria = "No HTTP entries found in target."
                plain_explanation = "Importing HAR capture to inventory all observed API endpoints."
            elif step_count == 1 and "web_api__endpoint_inventory" in tool_names:
                chosen_tool = "web_api__endpoint_inventory"
                chosen_input = {}
                hypothesis = "Endpoints follow resource-based REST conventions with consistent auth headers."
                confirm_criteria = "Grouped endpoints with clear path parameters and methods."
                refute_criteria = "Opaque single-endpoint RPC with no path structure."
                plain_explanation = "Building an endpoint inventory with methods, auth schemes, and status codes."
                finding_statement = "Identified REST API endpoints and authentication headers from HAR traffic."
                finding_confidence = 0.85
            elif "web_api__schema_inference" in tool_names:
                chosen_tool = "web_api__schema_inference"
                chosen_input = {"title": "Inferred API"}
                hypothesis = "Request and response bodies can be generalized into an OpenAPI 3.0 schema."
                confirm_criteria = "OpenAPI spec generated covering all observed endpoints."
                refute_criteria = "Malformed or unparseable payloads."
                plain_explanation = "Inferring an OpenAPI 3.0 specification from captured request/response bodies."
                finding_statement = "Generated OpenAPI 3.0 specification covering all observed endpoints."
                finding_confidence = 0.91

        latency_ms = max(1, int((time.perf_counter() - start) * 1000))
        response_payload = {
            "hypothesis": hypothesis or "Investigating target structure based on available evidence.",
            "confirm_criteria": confirm_criteria or "Consistent structural pattern observed.",
            "refute_criteria": refute_criteria or "Contradictory or unparseable output.",
            "plain_explanation": plain_explanation or "Running next diagnostic probe.",
            "finding_statement": finding_statement,
            "finding_confidence": finding_confidence,
            "done": step_count >= 4 or chosen_tool is None,
        }

        calls = []
        if chosen_tool and step_count < 4:
            calls.append(
                ToolCall(
                    id=f"mock_call_{step_count}",
                    name=chosen_tool,
                    input=chosen_input,
                )
            )

        return LLMResponse(
            text=json.dumps(response_payload),
            tool_calls=calls,
            input_tokens=320,
            output_tokens=140,
            cost_usd=0.00306,
            latency_ms=latency_ms,
            provider="mock",
            model="mock-re-1",
        )


def get_llm_adapter(provider: str | None = None) -> LLMAdapter:
    prov = (provider or settings.llm_provider).lower()
    if prov == "claude" and settings.anthropic_api_key:
        return ClaudeAdapter()
    return MockLLMAdapter()
