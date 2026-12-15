"""Shared model-call plumbing: strict-JSON extraction, validation + one repair retry, call logging, rate limiting."""
from __future__ import annotations

import json
import re
import threading
import time
from collections import deque
from typing import Literal

from pydantic import BaseModel, ConfigDict, ValidationError, field_validator

from .. import db
from ..config import settings
from ..errors import ApiError
from ..util import now_iso
from .providers import LLMProvider, LLMResult, ProviderError


class Claim(BaseModel):
    model_config = ConfigDict(extra="ignore")
    text: str
    type: Literal["fact", "inference"] = "inference"
    confidence: Literal["low", "medium", "high"] = "low"
    evidence_event_ids: list[int] = []

    @field_validator("type", "confidence", mode="before")
    @classmethod
    def _lower(cls, v):
        return v.strip().lower() if isinstance(v, str) else v

    @field_validator("evidence_event_ids", mode="before")
    @classmethod
    def _ids(cls, v):
        out = []
        for x in v or []:
            if isinstance(x, bool):
                continue
            if isinstance(x, str):
                x = x.strip().lstrip("Ee#")
            try:
                out.append(int(x))
            except (TypeError, ValueError):
                continue
        return out


class Stage(BaseModel):
    model_config = ConfigDict(extra="ignore")
    stage: str
    tactic: str = ""
    narrative: str = ""
    claims: list[Claim] = []


class Story(BaseModel):
    model_config = ConfigDict(extra="ignore")
    executive_summary: str
    attack_story: list[Stage]
    root_cause_hypothesis: str = "Unknown"
    scope_and_impact: str = "Unknown"
    containment_steps: list[str] = []
    recommendations: list[str] = []
    open_questions: list[str] = []


class CopilotAnswer(BaseModel):
    model_config = ConfigDict(extra="ignore")
    answer_summary: str
    claims: list[Claim] = []


def extract_json(text: str) -> dict:
    text = text.strip()
    text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text, flags=re.I)
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end <= start:
        raise ValueError("no JSON object found in model output")
    return json.loads(text[start : end + 1])


def log_call(case_id: str | None, kind: str, provider: LLMProvider, redacted: bool, res: LLMResult | None, ok: bool) -> None:
    db.run("INSERT INTO ai_calls (case_id, at, kind, provider, model, redacted, input_tokens, output_tokens, ok) VALUES (?,?,?,?,?,?,?,?,?)",
           (case_id, now_iso(), kind, provider.name, res.model if res else provider.model, int(redacted),
            res.input_tokens if res else 0, res.output_tokens if res else 0, int(ok)))  # token counts only, never content


def call_json(provider: LLMProvider, *, case_id: str, kind: str, system: str, user: str, model_cls: type[BaseModel], redacted: bool,
              max_tokens: int = 4096) -> tuple[dict, LLMResult]:
    """Call the model, parse strict JSON, validate with Pydantic; on failure retry ONCE with a repair prompt."""
    last_err = ""
    prompt = user
    for attempt in range(2):
        try:
            res = provider.complete(system, prompt, kind=kind, max_tokens=max_tokens)
        except ProviderError as exc:
            log_call(case_id, kind, provider, redacted, None, False)
            raise ApiError(502, "ai_provider_error", str(exc)) from exc
        log_call(case_id, kind, provider, redacted, res, True)
        try:
            data = model_cls.model_validate(extract_json(res.text)).model_dump()
            return data, res
        except (ValueError, ValidationError) as exc:
            last_err = str(exc)[:400]
            prompt = (user + "\n\nYour previous reply was not valid JSON for the required schema. Error: " + last_err +
                      "\nPrevious reply (truncated):\n" + res.text[:1500] + "\n\nReturn ONLY the corrected JSON object, nothing else.")
    raise ApiError(502, "ai_invalid_output", "The model did not return valid structured output after one repair attempt: " + last_err)


class RateLimiter:
    def __init__(self):
        self._hits: deque[float] = deque()
        self._lock = threading.Lock()

    def check(self) -> None:
        limit = settings.ai_rate_limit_per_minute
        now = time.monotonic()
        with self._lock:
            while self._hits and now - self._hits[0] > 60:
                self._hits.popleft()
            if len(self._hits) >= limit:
                raise ApiError(429, "rate_limited", f"AI endpoints are limited to {limit} calls per minute. Try again shortly.")
            self._hits.append(now)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


rate_limiter = RateLimiter()
