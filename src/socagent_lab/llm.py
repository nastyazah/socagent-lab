"""LLM backends. The agent only sees the LLMBackend protocol, so the same evaluation runs on a
local Ollama model, a cached replay, a scripted fake (tests), or any other provider later."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Protocol


@dataclass
class ToolCall:
    name: str
    arguments: dict


@dataclass
class LLMResponse:
    content: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    stats: dict = field(default_factory=dict)  # eval_count, eval_duration(ns), prompt_eval_count, ...

    def to_json(self) -> dict:
        return {"content": self.content, "stats": self.stats,
                "tool_calls": [{"name": t.name, "arguments": t.arguments} for t in self.tool_calls]}

    @staticmethod
    def from_json(d: dict) -> "LLMResponse":
        return LLMResponse(d.get("content", ""), [ToolCall(t["name"], t["arguments"]) for t in d.get("tool_calls", [])],
                           d.get("stats", {}))


class LLMBackend(Protocol):
    name: str

    def chat(self, messages: list[dict], tools: list[dict] | None = None,
             response_format: dict | None = None, options: dict | None = None) -> LLMResponse: ...


class OllamaBackend:
    def __init__(self, model: str, host: str | None = None, think: bool | None = None, timeout: float | None = None):
        from ollama import Client  # lazy: the rest of the project needs no LLM dependency
        self.name = model
        kw: dict[str, Any] = {}
        if host:
            kw["host"] = host
        if timeout:
            kw["timeout"] = timeout
        self.client = Client(**kw)
        self.think = think

    def chat(self, messages, tools=None, response_format=None, options=None) -> LLMResponse:
        kw: dict[str, Any] = {"model": self.name, "messages": messages, "options": options or {}}
        if tools:
            kw["tools"] = tools
        if response_format:
            kw["format"] = response_format
        if self.think is not None:
            kw["think"] = self.think
        r = self.client.chat(**kw)
        calls = [ToolCall(tc.function.name, dict(tc.function.arguments or {})) for tc in (r.message.tool_calls or [])]
        stats = {k: getattr(r, k, None) for k in ("total_duration", "load_duration", "prompt_eval_count",
                                                  "prompt_eval_duration", "eval_count", "eval_duration")}
        return LLMResponse(r.message.content or "", calls, stats)


class AnthropicBackend:
    """Ceiling-check backend: runs the SAME frozen pipeline on a much stronger hosted model.

    Use ONLY with synthetic logs (data leaves the machine). Triage mode only: it needs plain request/JSON answer,
    not the free tool loop. Structured output is forced through a single tool whose input_schema is our JSON schema.
    The API key is read from the ANTHROPIC_API_KEY environment variable by the SDK; never paste it anywhere.
    """

    def __init__(self, model: str, client=None):
        self.name = model
        if client is None:
            import anthropic  # lazy: not needed for anything else
            client = anthropic.Anthropic()
        self.client = client

    def chat(self, messages, tools=None, response_format=None, options=None) -> LLMResponse:
        if tools:
            raise NotImplementedError("AnthropicBackend supports --mode triage (no free tool loop)")
        opts = options or {}
        system = "\n\n".join(m["content"] for m in messages if m["role"] == "system")
        conv = [{"role": m["role"], "content": m["content"]} for m in messages if m["role"] in ("user", "assistant")]
        kw: dict[str, Any] = {"model": self.name, "max_tokens": int(opts.get("num_predict", 1024)), "messages": conv,
                              "temperature": opts.get("temperature", 0)}
        if system:
            kw["system"] = system
        if response_format:
            kw["tools"] = [{"name": "report", "description": "Return the structured answer.", "input_schema": response_format}]
            kw["tool_choice"] = {"type": "tool", "name": "report"}
        try:
            r = self.client.messages.create(**kw)
        except Exception as exc:
            if "temperature" not in str(exc).lower():
                raise
            kw.pop("temperature")          # some models reject an explicit temperature
            r = self.client.messages.create(**kw)
        text = ""
        for block in r.content:
            if getattr(block, "type", None) == "tool_use":
                text = json.dumps(block.input)
            elif getattr(block, "type", None) == "text" and not text:
                text += block.text
        usage = getattr(r, "usage", None)
        stats = {"prompt_eval_count": getattr(usage, "input_tokens", None), "eval_count": getattr(usage, "output_tokens", None)}
        return LLMResponse(text, [], stats)


class CacheMiss(RuntimeError):
    pass


class ReplayBackend:
    def __init__(self, name: str):
        self.name = name

    def chat(self, messages, tools=None, response_format=None, options=None) -> LLMResponse:
        raise CacheMiss("request is not in the cache: the prompt, schema or options changed")


class CachedBackend:
    """Disk cache keyed by the full request. Makes slow CPU evaluations resumable and re-scorable for free."""

    def __init__(self, inner: LLMBackend, path: Path):
        self.inner, self.path, self.name = inner, Path(path), inner.name
        self.hits = self.misses = 0
        self.used: set[str] = set()
        self._mem: dict[str, dict] = {}
        if self.path.exists():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    rec = json.loads(line)
                    self._mem[rec["key"]] = rec["response"]

    def _key(self, messages, tools, response_format, options) -> str:
        blob = json.dumps({"m": self.name, "msgs": messages, "tools": tools, "fmt": response_format, "opts": options},
                          sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()

    def chat(self, messages, tools=None, response_format=None, options=None) -> LLMResponse:
        key = self._key(messages, tools, response_format, options)
        self.used.add(key)
        if key in self._mem:
            self.hits += 1
            return LLMResponse.from_json(self._mem[key])
        self.misses += 1
        resp = self.inner.chat(messages, tools, response_format, options)
        self._mem[key] = resp.to_json()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps({"key": key, "response": self._mem[key]}, ensure_ascii=False) + "\n")
        return resp

    def export(self, path: Path) -> int:
        path = Path(path)
        kept: dict[str, dict] = {}
        if path.exists():
            for line in path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    rec = json.loads(line)
                    kept[rec["key"]] = rec["response"]
        for key in self.used:
            if key in self._mem:
                kept[key] = self._mem[key]
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            for key in sorted(kept):
                f.write(json.dumps({"key": key, "response": kept[key]}, ensure_ascii=False) + "\n")
        return len(kept)


class ScriptedBackend:
    """Deterministic fake for tests: a list of responses (consumed in order) or a callable."""

    def __init__(self, script: list[LLMResponse] | Callable[[list[dict], dict], LLMResponse], name: str = "scripted"):
        self.script, self.name, self.calls = script, name, []

    def chat(self, messages, tools=None, response_format=None, options=None) -> LLMResponse:
        self.calls.append({"messages": json.loads(json.dumps(messages)), "tools": tools, "format": response_format})
        if callable(self.script):
            return self.script(messages, {"tools": tools, "format": response_format})
        return self.script.pop(0)
