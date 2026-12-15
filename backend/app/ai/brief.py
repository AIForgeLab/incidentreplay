"""Builds the compact 'case brief' sent to the model. Never raw logs: only deterministic outputs
(findings, chain, IOCs) plus the specific evidence events they reference, trimmed to key fields."""
from __future__ import annotations

from .. import db
from ..detection.engine import list_findings
from ..detection.iocs import list_iocs
from ..detection.chain import load_chains
from ..detection.base import SEVERITY_ORDER
from ..events import events_by_ids
from ..util import truncate

MAX_FINDINGS = 40
MAX_EVENTS = 150
MAX_IOCS = 60


def trim_event(e: dict) -> dict:
    x = e.get("extra") or {}
    out = {
        "id": e["id"], "time": e.get("timestamp"), "host": e.get("host"), "user": e.get("user"), "type": e.get("event_type"),
        "code": e.get("event_code"), "process": e.get("process_path") or e.get("process_name"), "pid": e.get("process_id"),
        "parent": e.get("parent_process_name"), "command_line": truncate(e.get("command_line"), 300), "file": e.get("file_path"),
        "registry": e.get("registry_key"), "src_ip": e.get("src_ip"), "dst_ip": e.get("dst_ip"), "dst_port": e.get("dst_port"),
        "domain": e.get("domain"), "target_image": e.get("target_image"),
        "sha256": e.get("hash_sha256"), "details": {k: truncate(str(v), 200) for k, v in x.items() if k in
                                                    ("task_name", "task_command", "group_name", "member", "service_name", "service_path", "granted_access", "logon_type")},
    }
    return {k: v for k, v in out.items() if v not in (None, "", {}, [])}


def build_brief(case_id: str, *, max_events: int = MAX_EVENTS) -> tuple[dict, list[dict]]:
    """Returns (brief, events_included). Events are raw (unredacted) dicts; redaction is applied by the caller."""
    case = db.row("SELECT title, customer, severity, incident_start_time FROM cases WHERE id=?", (case_id,)) or {}
    findings = [f for f in list_findings(case_id) if f["analyst_status"] != "rejected"][:MAX_FINDINGS]
    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f["severity"], 0), f["first_time"] or ""))
    ids: list[int] = []
    seen: set[int] = set()
    for f in findings:  # prioritize by severity
        for i in f["evidence_event_ids"]:
            if i not in seen and len(ids) < max_events:
                seen.add(i)
                ids.append(i)
    events = events_by_ids(case_id, ids)
    included = {e["id"] for e in events}
    brief = {
        "case": {"title": case.get("title"), "severity": case.get("severity"), "incident_start_time": case.get("incident_start_time")},
        "findings": [{
            "finding_id": f["id"], "title": f["title"], "severity": f["severity"], "confidence": f["confidence"],
            "tactic": f["attack_tactic"], "technique": f["attack_technique"], "technique_name": f.get("attack_technique_name"),
            "first_time": f["first_time"], "analyst_status": f["analyst_status"],
            "why_it_fired": f["explanation"], "notes": f["notes"], "entities": {k: v for k, v in f["entities"].items() if v not in (None, "", [])},
            "evidence_event_ids": [i for i in f["evidence_event_ids"] if i in included],
        } for f in findings],
        "attack_chain": [{
            "chain": c["chain_id"], "host": c["host"], "stages": [{"order": n["ord"], "time": n["time"], "tactic": n["tactic"], "title": n["title"],
                                                                  "evidence_event_ids": [i for i in n["evidence_event_ids"] if i in included]} for n in c["nodes"]],
        } for c in load_chains(case_id)],
        "iocs": [{"type": i["type"], "value": i["value"], "count": i["count"]} for i in list_iocs(case_id)[:MAX_IOCS]],
        "events": [trim_event(e) for e in events],
    }
    return brief, events
