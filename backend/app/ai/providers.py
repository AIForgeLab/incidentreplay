"""LLM provider abstraction. ClaudeProvider talks to the Anthropic Messages API over stdlib HTTP;
OpenAICompatProvider talks to any OpenAI-style /chat/completions endpoint (Gemini, NVIDIA, OpenRouter, Ollama, ...);
FakeProvider returns deterministic, schema-valid output built from the brief (offline demo + tests)."""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass

from . import narrative
from ..config import OFFLINE_PROVIDER_NAMES, OPENAI_COMPAT_NAMES, settings


class ProviderError(Exception):
    """Provider failed (network, auth, malformed response). Message is safe to show the user."""


@dataclass
class LLMResult:
    text: str
    input_tokens: int
    output_tokens: int
    model: str


class LLMProvider:
    name = "base"
    model = ""

    def complete(self, system: str, user: str, *, kind: str = "story", max_tokens: int = 4096) -> LLMResult:  # pragma: no cover
        raise NotImplementedError


class ClaudeProvider(LLMProvider):
    name = "claude"
    URL = "https://api.anthropic.com/v1/messages"

    def __init__(self, api_key: str | None = None, model: str | None = None):
        self.api_key = api_key or settings.anthropic_api_key
        self.model = model or settings.llm_model
        if not self.api_key:
            raise ProviderError("ANTHROPIC_API_KEY is not set. Add it to .env, or set LLM_PROVIDER=fake to use the offline demo provider.")

    def complete(self, system: str, user: str, *, kind: str = "story", max_tokens: int = 4096) -> LLMResult:
        body = json.dumps({"model": self.model, "max_tokens": max_tokens, "system": system,
                           "messages": [{"role": "user", "content": user}]}).encode()
        req = urllib.request.Request(self.URL, data=body, method="POST", headers={
            "content-type": "application/json", "x-api-key": self.api_key or "", "anthropic-version": "2023-06-01"})
        try:
            with urllib.request.urlopen(req, timeout=settings.ai_timeout_seconds) as resp:
                data = json.loads(resp.read().decode())
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")[:300]
            if exc.code in (401, 403):
                raise ProviderError("The Anthropic API rejected the API key (401/403). Check ANTHROPIC_API_KEY.") from exc
            if exc.code == 429:
                raise ProviderError("The Anthropic API rate limit was hit. Wait a moment and try again.") from exc
            raise ProviderError(f"The Anthropic API returned HTTP {exc.code}: {detail}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ProviderError(f"Could not reach the Anthropic API: {exc}") from exc
        try:
            text = "".join(b.get("text", "") for b in data["content"] if b.get("type") == "text")
            usage = data.get("usage", {})
            return LLMResult(text, int(usage.get("input_tokens", 0)), int(usage.get("output_tokens", 0)), data.get("model", self.model))
        except (KeyError, TypeError, ValueError) as exc:
            raise ProviderError("Unexpected response shape from the Anthropic API.") from exc


class OpenAICompatProvider(LLMProvider):
    """Any endpoint that speaks the OpenAI Chat Completions format. Configure with LLM_BASE_URL, LLM_API_KEY, LLM_MODEL,
    or use a preset name (LLM_PROVIDER=gemini / nvidia) that fills in the base URL and a default model."""

    def __init__(self, name: str = "openai_compat", api_key: str | None = None, base_url: str | None = None, model: str | None = None):
        self.name = name
        self.api_key = api_key or settings.llm_api_key
        self.base_url = (base_url or settings.llm_base_url or "").rstrip("/")
        self.model = model or settings.llm_model
        if not self.api_key:
            raise ProviderError(f"LLM_API_KEY is not set for provider '{name}'. Add it to .env, or set LLM_PROVIDER=fake to use the offline demo provider.")
        if not self.base_url:
            raise ProviderError(f"LLM_BASE_URL is not set for provider '{name}'. Set it to the API base (ending in /v1 or similar), or use LLM_PROVIDER=gemini / nvidia.")

    def complete(self, system: str, user: str, *, kind: str = "story", max_tokens: int = 4096) -> LLMResult:
        label = f"The {self.name} API"
        body = json.dumps({"model": self.model, "max_tokens": max_tokens, "temperature": 0.2,
                           "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}).encode()
        req = urllib.request.Request(f"{self.base_url}/chat/completions", data=body, method="POST", headers={
            "content-type": "application/json", "authorization": f"Bearer {self.api_key}"})
        try:
            with urllib.request.urlopen(req, timeout=settings.ai_timeout_seconds) as resp:
                data = json.loads(resp.read().decode())
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")[:300]
            if exc.code in (401, 403):
                raise ProviderError(f"{label} rejected the API key ({exc.code}). Check LLM_API_KEY.") from exc
            if exc.code == 404:
                raise ProviderError(f"{label} returned 404. Check LLM_BASE_URL and that LLM_MODEL '{self.model}' exists: {detail}") from exc
            if exc.code == 429:
                raise ProviderError(f"{label} rate limit or free-tier quota was hit. Wait a moment and try again.") from exc
            raise ProviderError(f"{label} returned HTTP {exc.code}: {detail}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ProviderError(f"Could not reach the {self.name} API: {exc}") from exc
        except ValueError as exc:
            raise ProviderError(f"{label} returned a response that is not JSON.") from exc
        try:
            content = data["choices"][0]["message"].get("content")
            if isinstance(content, list):  # some servers return content parts
                content = "".join(p.get("text", "") for p in content if isinstance(p, dict))
            usage = data.get("usage") or {}
            return LLMResult(content or "", int(usage.get("prompt_tokens", 0)), int(usage.get("completion_tokens", 0)), data.get("model") or self.model)
        except (KeyError, IndexError, TypeError, ValueError, AttributeError) as exc:
            raise ProviderError(f"Unexpected response shape from the {self.name} API.") from exc


# --------------------------------------------------------------------------- offline provider (built-in narrative engine)
def _extract(tag: str, text: str) -> dict:
    m = re.search(rf"<{tag}>\s*(.*?)\s*</{tag}>", text, re.S)
    return json.loads(m.group(1)) if m else {}


class OfflineProvider(LLMProvider):
    """Built-in narrative engine (no API key, no network). See narrative.py: deterministic templates and a technique
    knowledge base turn the brief into a story; the copilot matches question intents. Output goes through the same verifier."""
    name = "offline"
    model = "incidentreplay-narrative-engine-1"

    def complete(self, system: str, user: str, *, kind: str = "story", max_tokens: int = 4096) -> LLMResult:
        brief = _extract("case_brief", user)
        if kind == "copilot":
            out = narrative.answer_question(brief, _extract("question", user).get("question", ""))
        else:
            out = narrative.compose_story(brief)
        text = json.dumps(out)
        return LLMResult(text, max(1, len(user) // 4), max(1, len(text) // 4), self.model)


FakeProvider = OfflineProvider  # backwards-compatible name used by tests and older code


def get_provider(name: str | None = None) -> LLMProvider:
    name = (name or settings.llm_provider).lower()
    if name == "claude":
        return ClaudeProvider()
    if name in OPENAI_COMPAT_NAMES:
        return OpenAICompatProvider(name)
    if name in OFFLINE_PROVIDER_NAMES:
        return OfflineProvider()
    raise ProviderError(f"Unknown LLM_PROVIDER '{name}'. Use 'offline' (default), 'claude', 'gemini', 'nvidia' or 'openai_compat'.")
