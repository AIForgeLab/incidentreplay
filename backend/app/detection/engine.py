"""Detection orchestration: load events, run rules, upsert findings (idempotent), rebuild chain + IOCs."""
from __future__ import annotations

import logging
from collections import Counter

from .. import db
from ..config import ROOT
from ..events import to_event
from ..util import dumps, loads, now_iso
from . import rules as _rules  # noqa: F401  (registers built-in rules)
from .base import REGISTRY, SEVERITY_ORDER, TACTICS, DetectionConfig, DetectionContext, FindingCandidate, Rule
from .chain import build_chains, persist_chains
from .iocs import refresh_iocs
from .sigma import load_sigma_rules

log = logging.getLogger("incidentreplay.detection")
SIGMA_DIR = ROOT / "backend" / "app" / "detection" / "sigma_rules"


def all_rules(include_sigma: bool = True) -> list[Rule]:
    rules = [REGISTRY[k] for k in sorted(REGISTRY)]
    if include_sigma:
        rules += load_sigma_rules(SIGMA_DIR)
    return rules


def load_context(case_id: str, config: DetectionConfig | None = None) -> DetectionContext:
    rows = db.rows("SELECT * FROM events WHERE case_id=? ORDER BY timestamp IS NULL, timestamp, id", (case_id,))
    return DetectionContext([to_event(r) for r in rows], config)


def run_rules(ctx: DetectionContext, include_sigma: bool = True) -> list[FindingCandidate]:
    out: list[FindingCandidate] = []
    for rule in all_rules(include_sigma):
        try:
            out.extend(rule.run(ctx))
        except Exception:  # a broken rule must not take down the run
            log.exception("rule %s failed", rule.id)
    return out


def _row_values(case_id: str, c: FindingCandidate) -> dict:
    return {
        "case_id": case_id, "rule_id": c.rule_id, "dedupe_key": c.dedupe_key, "title": c.title, "severity": c.severity,
        "confidence": c.confidence, "confidence_score": c.score, "attack_tactic": c.tactic, "attack_technique": c.technique,
        "attack_technique_name": c.technique_name, "evidence_event_ids": dumps(c.evidence_event_ids), "explanation": c.explanation,
        "entities": dumps(c.entities), "notes": dumps(c.notes), "host": c.host, "first_time": c.first_time, "last_time": c.last_time,
    }


def run_detection(case_id: str, config: DetectionConfig | None = None, include_sigma: bool = True) -> dict:
    ctx = load_context(case_id, config)
    candidates = run_rules(ctx, include_sigma)
    now = now_iso()
    existing = {r["dedupe_key"]: r for r in db.rows("SELECT id, dedupe_key, analyst_status, machine_generated FROM findings WHERE case_id=?", (case_id,))}
    produced: set[str] = set()
    created = updated = 0
    for c in candidates:
        produced.add(c.dedupe_key)
        vals = _row_values(case_id, c)
        cur = existing.get(c.dedupe_key)
        if cur is None:
            cols = list(vals) + ["created_at", "updated_at"]
            db.run(f"INSERT INTO findings ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})", list(vals.values()) + [now, now])
            created += 1
        elif cur["analyst_status"] == "pending" and cur["machine_generated"]:
            sets = ", ".join(f"{k}=?" for k in vals if k not in ("case_id", "dedupe_key"))
            db.run(f"UPDATE findings SET {sets}, updated_at=? WHERE id=?",
                   [v for k, v in vals.items() if k not in ("case_id", "dedupe_key")] + [now, cur["id"]])
            updated += 1
        # analyst-reviewed findings are never touched
    removed = 0
    for key, cur in existing.items():
        if key not in produced and cur["analyst_status"] == "pending" and cur["machine_generated"]:
            db.run("DELETE FROM findings WHERE id=?", (cur["id"],))
            removed += 1
    rebuild_derived(case_id, ctx)
    summary = findings_stats(case_id)
    return {"created": created, "updated": updated, "removed": removed, "rules_run": len(all_rules(include_sigma)),
            "events_analyzed": len(ctx.events), "findings_total": summary["total"]}


def finding_out(r: dict) -> dict:
    r = dict(r)
    for k, d in (("evidence_event_ids", []), ("entities", {}), ("notes", [])):
        r[k] = loads(r.get(k), d)
    return r


def list_findings(case_id: str, severity: str | None = None, tactic: str | None = None, status: str | None = None) -> list[dict]:
    sql, params = "SELECT * FROM findings WHERE case_id=?", [case_id]
    for col, val in (("severity", severity), ("attack_tactic", tactic), ("analyst_status", status)):
        if val:
            sql += f" AND {col}=?"
            params.append(val)
    rows = [finding_out(r) for r in db.rows(sql, params)]
    rows.sort(key=lambda r: (-SEVERITY_ORDER.get(r["severity"], 0), r["first_time"] or ""))
    return rows


def rebuild_derived(case_id: str, ctx: DetectionContext | None = None) -> None:
    """Chain + IOCs depend on which findings are not rejected, so refresh after every review action."""
    ctx = ctx or load_context(case_id)
    live = [f for f in list_findings(case_id) if f["analyst_status"] != "rejected"]
    persist_chains(case_id, build_chains(live, ctx))
    refresh_iocs(case_id, ctx.cfg)


def findings_stats(case_id: str) -> dict:
    rows = list_findings(case_id)
    by_tactic: Counter[str] = Counter()
    by_sev: Counter[str] = Counter()
    by_status: Counter[str] = Counter()
    for r in rows:
        if r["analyst_status"] == "rejected":
            by_status["rejected"] += 1
            continue
        by_tactic[r["attack_tactic"]] += 1
        by_sev[r["severity"]] += 1
        by_status[r["analyst_status"]] += 1
    return {"total": len(rows), "by_severity": dict(by_sev), "by_tactic": dict(by_tactic), "by_status": dict(by_status),
            "coverage": [{"tactic": t, "count": by_tactic.get(t, 0)} for t in TACTICS]}
