"""Citation verifier: the code that keeps the AI honest.

For every claim it checks that
  (a) each cited event ID exists in THIS case,
  (b) every 'fact' claim cites at least one event,
  (c) cited events were actually part of the brief sent to the model,
  (d) entities named in a 'fact' claim (IPs, hashes, files, domains, known hosts/users) appear in at least one cited event.
Failures are never silently dropped or shown as verified: the claim is marked 'unverified' with reasons, and a
fact that fails grounding is downgraded to inference/low.
"""
from __future__ import annotations

import json
import re
from typing import Any, Iterable

from .. import db
from ..events import to_event

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
HASH_RE = re.compile(r"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{32})\b")
FILE_RE = re.compile(r"[\w\-.]+\.(?:exe|dll|zip|ps1|bat|cmd|vbs|js|hta|lnk|scr|7z|rar|docm|xlsm|iso|dmp|sys|tmp)\b", re.I)
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|info|biz|ru|cn|xyz|top|invalid|example|test|local|corp)\b", re.I)


class VerifierContext:
    def __init__(self, case_id: str, brief_ids: Iterable[int], hosts: set[str] | None = None, users: set[str] | None = None):
        self.case_id = case_id
        self.brief_ids = set(brief_ids)
        self._cache: dict[int, dict | None] = {}
        if hosts is None or users is None:
            rows = db.rows("SELECT DISTINCT host, user FROM events WHERE case_id=?", (case_id,))
            hosts = {r["host"] for r in rows if r["host"]}
            users = {r["user"].split("\\")[-1] for r in rows if r["user"]}
        self.hosts = {h.lower() for h in hosts if len(h) >= 3}
        self.users = {u.lower() for u in users if len(u) >= 3 and u.lower() not in ("system", "admin")}

    def event(self, event_id: int) -> dict | None:
        if event_id not in self._cache:
            r = db.row("SELECT * FROM events WHERE id=? AND case_id=?", (event_id, self.case_id))
            self._cache[event_id] = to_event(r, raw=True) if r else None
        return self._cache[event_id]


def event_haystack(e: dict) -> str:
    parts: list[str] = []
    for k, v in e.items():
        if k in ("raw",):
            continue
        if isinstance(v, dict):
            parts.append(json.dumps(v, default=str))
        elif v is not None:
            parts.append(str(v))
    if e.get("raw") is not None:
        parts.append(json.dumps(e["raw"], default=str))
    return "\n".join(parts).lower().replace("\\\\", "\\")


def claim_entities(text: str, ctx: VerifierContext) -> list[str]:
    ents: list[str] = []
    ents += IP_RE.findall(text)
    ents += HASH_RE.findall(text)
    ents += FILE_RE.findall(text)
    ents += DOMAIN_RE.findall(text)
    low = text.lower()
    for name in ctx.hosts | ctx.users:
        if re.search(r"(?<![a-z0-9])" + re.escape(name) + r"(?![a-z0-9])", low):
            ents.append(name)
    seen: set[str] = set()
    unique: list[str] = []
    for e in ents:
        if e.lower() not in seen:
            seen.add(e.lower())
            unique.append(e)
    return unique


def verify_claim(claim: dict, ctx: VerifierContext) -> dict:
    out = dict(claim)
    reasons: list[str] = []
    cited = []
    for i in claim.get("evidence_event_ids") or []:
        if isinstance(i, bool) or not isinstance(i, (int, float, str)):
            continue
        try:
            cited.append(int(i))
        except (TypeError, ValueError):
            continue
    cited = list(dict.fromkeys(cited))
    is_fact = out.get("type") == "fact"
    missing = [i for i in cited if ctx.event(i) is None]
    outside = [i for i in cited if i not in missing and i not in ctx.brief_ids]
    valid = [i for i in cited if i not in missing and i in ctx.brief_ids]
    if missing:
        reasons.append("cited event(s) do not exist in this case: " + ", ".join(f"E{i}" for i in missing))
    if outside:
        reasons.append("cited event(s) were not in the evidence given to the model: " + ", ".join(f"E{i}" for i in outside))
    if is_fact and not cited:
        reasons.append("fact claim has no citation")
    elif is_fact and not valid and not missing and not outside:
        reasons.append("fact claim has no usable citation")
    downgraded = False
    if is_fact and valid:
        hay = "\n".join(event_haystack(ev) for ev in (ctx.event(i) for i in valid) if ev)
        absent = [e for e in claim_entities(str(out.get("text", "")), ctx) if e.lower().replace("\\\\", "\\") not in hay]
        if absent:
            reasons.append("not found in the cited events: " + ", ".join(absent[:6]))
            out["type"], out["confidence"], downgraded = "inference", "low", True
    out["invalid_event_ids"] = missing + outside
    out["valid_event_ids"] = valid
    out["downgraded"] = downgraded
    out["verification_reasons"] = reasons
    out["status"] = "unverified" if reasons else ("verified" if out["type"] == "fact" else "inference")
    return out


def summarize(claims: list[dict]) -> dict:
    facts = [c for c in claims if c.get("type") == "fact" or c.get("downgraded")]
    return {
        "claims_total": len(claims),
        "claims_verified": sum(1 for c in claims if c["status"] != "unverified"),
        "claims_unverified": sum(1 for c in claims if c["status"] == "unverified"),
        "facts_total": len(facts),
        "facts_verified": sum(1 for c in facts if c["status"] == "verified"),
        "downgraded": sum(1 for c in claims if c.get("downgraded")),
    }


def verify_story(story: dict, ctx: VerifierContext) -> tuple[dict, dict]:
    story = json.loads(json.dumps(story))  # deep copy
    all_claims: list[dict] = []
    for stage in story.get("attack_story", []):
        stage["claims"] = [verify_claim(c, ctx) for c in stage.get("claims", [])]
        all_claims += stage["claims"]
    return story, summarize(all_claims)


def verify_claims(claims: list[dict], ctx: VerifierContext) -> tuple[list[dict], dict]:
    checked = [verify_claim(c, ctx) for c in claims]
    return checked, summarize(checked)


def _unused(_: Any) -> None:  # pragma: no cover
    return None
