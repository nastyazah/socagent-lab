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
    def __init__(self, model: str, host: str | None = None, think: bool | None = None):
        from ollama import Client  # lazy: the rest of the project needs no LLM dependency
        self.name = model
        self.client = Client(host=host) if host else Client()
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


class CachedBackend:
    """Disk cache keyed by the full request. Makes slow CPU evaluations resumable and re-scorable for free."""

    def __init__(self, inner: LLMBackend, path: Path):
        self.inner, self.path, self.name = inner, Path(path), inner.name
        self.hits = self.misses = 0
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


class ScriptedBackend:
    """Deterministic fake for tests: a list of responses (consumed in order) or a callable."""

    def __init__(self, script: list[LLMResponse] | Callable[[list[dict], dict], LLMResponse], name: str = "scripted"):
        self.script, self.name, self.calls = script, name, []

    def chat(self, messages, tools=None, response_format=None, options=None) -> LLMResponse:
        self.calls.append({"messages": json.loads(json.dumps(messages)), "tools": tools, "format": response_format})
        if callable(self.script):
            return self.script(messages, {"tools": tools, "format": response_format})
        return self.script.pop(0)
