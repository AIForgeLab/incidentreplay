"""Builds the report model from VERIFIED data only. All renderers consume this one structure."""
from __future__ import annotations

from collections import Counter

from .. import db
from ..ai.story import get_story
from ..detection.base import SEVERITY_ORDER
from ..detection.chain import load_chains
from ..detection.engine import all_rules, list_findings
from ..detection.iocs import defang, list_iocs
from ..errors import not_found
from ..util import now_iso
from ..config import OFFLINE_PROVIDER_NAMES

DISCLAIMER = ("This report is decision support for qualified incident-response analysts. Findings are produced by heuristic detection rules and may "
              "contain false positives or miss activity. It does not constitute a guarantee of detection, a statement of legal liability, or a legal conclusion.")
METHODOLOGY = ("Uploaded log evidence was hashed (SHA-256), normalized into a common event model and analysed offline with deterministic detection rules "
               "mapped to MITRE ATT&CK. Related findings were grouped into attack chains using process lineage and shared indicators. Where present, "
               "narrative text was generated from the findings, chain, indicators and referenced events (by the built-in offline narrative engine unless an external language model was explicitly configured); every cited event "
               "was machine-verified against the stored evidence, and a human analyst reviewed the findings.")
LIMITATIONS = [
    "Analysis covers only the log sources uploaded; activity outside those sources is not visible.",
    "Detection is rule-based and heuristic: absence of a finding is not proof of absence of malicious activity.",
    "Timestamps are normalized to UTC; host clock skew or tampering can affect ordering.",
    "Generated narrative may be incomplete; claims marked unverified or inference need analyst confirmation.",
]


def cite(ids: list[int], limit: int = 6) -> str:
    shown = " ".join(f"[E{i}]" for i in ids[:limit])
    return shown + (f" (+{len(ids) - limit} more)" if len(ids) > limit else "")


def _claims(story: dict | None) -> list[dict]:
    out = []
    for stage in (story or {}).get("attack_story", []):
        for c in stage.get("claims", []):
            out.append({**c, "stage": stage.get("stage"), "tactic": stage.get("tactic")})
    return out


def _para(text: str) -> dict:
    return {"type": "paragraph", "text": text}


def _bullets(items: list[str]) -> dict:
    return {"type": "bullets", "items": items}


def _table(header: list[str], rows: list[list], widths: list[float]) -> dict:
    return {"type": "table", "header": header, "rows": rows, "widths": widths}


def sev(s: str) -> dict:
    return {"text": s.upper(), "severity": s}


def short_ts(ts: str | None) -> str:
    """2026-03-14T09:12:09.000000Z -> 2026-03-14 09:12:09 (UTC)"""
    return ts[:19].replace("T", " ") if ts else "-"


def unique_accounts(users: list[str]) -> list[str]:
    by_short: dict[str, str] = {}
    for u in users:
        short = u.split("\\")[-1].lower()
        if short not in by_short or ("\\" in u and "\\" not in by_short[short]):
            by_short[short] = u
    return sorted(by_short.values(), key=str.lower)


def build_report_model(case_id: str, mode: str = "technical", include_unverified: bool = False, approved_by: str | None = None,
                       approved_at: str | None = None, version: int = 1) -> dict:
    case = db.row("SELECT * FROM cases WHERE id=?", (case_id,))
    if not case:
        raise not_found("case")
    executive = mode == "executive"
    findings = [f for f in list_findings(case_id) if f["analyst_status"] != "rejected"]
    chains = load_chains(case_id)
    iocs = list_iocs(case_id)
    files = db.rows("SELECT * FROM evidence_files WHERE case_id=? ORDER BY uploaded_at", (case_id,))
    hosts = db.rows("SELECT host, COUNT(*) AS n, MIN(timestamp) AS first, MAX(timestamp) AS last FROM events WHERE case_id=? GROUP BY host ORDER BY n DESC", (case_id,))
    users = unique_accounts([r["user"] for r in db.rows("SELECT DISTINCT user FROM events WHERE case_id=? AND user IS NOT NULL ORDER BY user", (case_id,))])
    try:
        sv = get_story(case_id)
    except Exception:
        sv = None
    story = sv["story"] if sv else None
    claims = _claims(story)

    usable: list[dict] = []
    unverified_list: list[dict] = []
    for c in claims:
        if c.get("review_status") == "rejected":
            continue
        trusted = c["status"] != "unverified" or c.get("review_status") in ("accepted", "edited")
        (usable if trusted or include_unverified else unverified_list).append(c)
    facts = [c for c in usable if c.get("type") == "fact" and c["status"] != "unverified"]

    def claim_line(c: dict) -> str:
        label = "" if c["status"] == "verified" else (" [INFERENCE]" if c["status"] == "inference" else " [UNVERIFIED]")
        return f"{c['display_text']}{label} {cite(c.get('valid_event_ids') or c.get('evidence_event_ids') or [])}".strip()

    sections: list[dict] = []
    sev_counts = Counter(f["severity"] for f in findings)
    top = max(findings, key=lambda f: SEVERITY_ORDER.get(f["severity"], 0), default=None)

    # 1. Executive summary
    if story and story.get("executive_summary"):
        summary = story["executive_summary"]
    else:
        tactics = list(dict.fromkeys(f["attack_tactic"] for f in findings))
        summary = (f"Automated analysis of the uploaded evidence produced {len(findings)} finding(s)"
                   + (f" spanning {', '.join(tactics)}" if tactics else "") + ". No attack-story narrative has been generated for this case; the content below is derived from deterministic detections.")
    key_lines = [claim_line(c) for c in facts[: (8 if executive else 40)]] or [f"{f['title']} ({f['attack_tactic']}, {f['attack_technique']}) {cite(f['evidence_event_ids'])}" for f in findings[:8]]
    sections.append({"title": "Executive Summary", "blocks": [
        _para(summary),
        _para("Findings by severity: " + (", ".join(f"{n} {s}" for s, n in sorted(sev_counts.items(), key=lambda kv: -SEVERITY_ORDER.get(kv[0], 0))) or "none") + "."),
        {"type": "heading3", "text": "Key findings"}, _bullets(key_lines or ["No findings."]),
    ]})

    # 2. Scope
    scope_blocks = [_table(["Host", "Events", "First seen (UTC)", "Last seen (UTC)"], [[h["host"], str(h["n"]), short_ts(h["first"]), short_ts(h["last"])] for h in hosts], [3, 1.2, 3, 3])]
    scope_blocks.append(_para("Accounts observed: " + (", ".join(users[:20]) or "none")))
    if story and story.get("scope_and_impact"):
        scope_blocks.append(_para(story["scope_and_impact"]))
    sections.append({"title": "Scope and Affected Assets", "blocks": scope_blocks})

    # 3. Timeline
    nodes = [n for c in chains for n in c["nodes"]]
    nodes.sort(key=lambda n: n["time"] or "")
    nodes = nodes[:10] if executive else nodes
    sections.append({"title": "Incident Timeline", "blocks": [
        _table(["Time (UTC)", "Host", "Tactic", "Event"], [[short_ts(n["time"]), n["host"] or "-", n["tactic"] or "-", f"{n['title']} {cite(n['evidence_event_ids'], 3)}"] for n in nodes] or [["-", "-", "-", "No findings"]], [2.8, 2, 2.2, 6])]})

    if not executive:
        # 4. Chain / ATT&CK
        sections.append({"title": "Attack Chain and ATT&CK Mapping", "blocks": [
            _table(["Tactic", "Technique", "Finding", "Confidence", "Analyst status"],
                   [[n["tactic"] or "-", n["technique"] or "-", n["title"], n.get("confidence") or "-", n.get("analyst_status") or "pending"] for c in chains for n in c["nodes"]] or [["-"] * 5],
                   [2.4, 2, 6.2, 1.8, 2])]})
        # 5. Narrative
        narrative: list[dict] = []
        usable_keys = {c.get("claim_key") for c in usable}
        for stage in (story or {}).get("attack_story", []):
            lines = [claim_line(c) for c in stage.get("claims", []) if c.get("claim_key") in usable_keys]
            if lines:
                narrative += [{"type": "heading3", "text": f"{stage.get('stage')} ({stage.get('tactic')})"}, _para(stage.get("narrative") or ""), _bullets(lines)]
        if narrative:
            sections.append({"title": "Attack Narrative", "blocks": narrative})
        # 6. Findings
        sections.append({"title": "Findings", "blocks": [
            _table(["Severity", "Finding", "Why it fired", "Evidence", "Status"],
                   [[sev(f["severity"]), f["title"], f["explanation"] or "", cite(f["evidence_event_ids"], 8), f["analyst_status"]] for f in findings] or [["-"] * 5],
                   [1.6, 4, 6, 2.6, 1.8])]})
        # 7. IOCs
        sections.append({"title": "Indicators of Compromise (defanged)", "blocks": [
            _table(["Type", "Value", "Count", "First seen (UTC)"], [[i["type"], defang(i["value"], i["type"]), str(i["count"]), short_ts(i["first_seen"])] for i in iocs] or [["-"] * 4], [2, 9, 1.2, 3.2])]})

    # root cause / containment / recommendations
    if story:
        if not executive:
            sections.append({"title": "Root Cause (hypothesis)", "blocks": [_para(story.get("root_cause_hypothesis") or "Unknown")]})
        sections.append({"title": "Containment, Eradication and Recovery", "blocks": [_bullets(story.get("containment_steps") or ["No steps proposed."])]})
        sections.append({"title": "Recommendations", "blocks": [_bullets(story.get("recommendations") or ["No recommendations."])]})
        if story.get("open_questions") and not executive:
            sections.append({"title": "Open Questions", "blocks": [_bullets(story["open_questions"])]})
    else:
        sections.append({"title": "Containment and Recommendations", "blocks": [_bullets([
            "Isolate affected hosts after preserving evidence.", "Block the external indicators listed in this report.",
            "Reset credentials for accounts involved in findings.", "Remove identified persistence mechanisms after capturing copies."])]})

    # appendices
    verification = (sv or {}).get("verification") or {}
    offline = sv is not None and sv["provider"] in OFFLINE_PROVIDER_NAMES
    ai_text = ("No generated narrative content is included in this report." if not (story and sv) else
               (f"Narrative sections were generated by the built-in offline narrative engine ({sv['model']}, story v{sv['version']}) from deterministic "
                "detection results, a MITRE ATT&CK knowledge base and report templates. No language model or external service was used and no data left the machine. "
                if offline else
                f"Narrative sections were drafted by an external AI model ({sv['provider']} / {sv['model']}, story v{sv['version']}, "
                f"{'with' if sv['redacted'] else 'without'} pseudonymization of usernames, hostnames and private IPs). ")
               + f"Citation verification: {verification.get('claims_verified', 0)} of {verification.get('claims_total', 0)} claims verified against stored events "
               f"({verification.get('facts_verified', 0)} of {verification.get('facts_total', 0)} factual claims). "
               f"{('Unverified claims are excluded from the main sections' + (' and listed in Appendix F.' if not executive else ' of this summary.')) if not include_unverified else 'Unverified claims are included and flagged [UNVERIFIED].'}")
    app: list[dict] = []
    if not executive:
        app.append({"title": "Appendix A: Evidence Files", "blocks": [
            _table(["File", "Type", "Size (bytes)", "SHA-256", "Parse"], [[f["filename"], f["source_type"], str(f["size_bytes"]), f["sha256"], f["parse_status"]] for f in files] or [["-"] * 5], [3.2, 2, 1.8, 7, 1.6])]})
        app.append({"title": "Appendix B: Methodology", "blocks": [_para(METHODOLOGY)]})
        rules_fired = Counter(f["rule_id"] for f in findings)
        names = {r.id: r for r in all_rules()}
        app.append({"title": "Appendix C: Detection Rules Fired", "blocks": [
            _table(["Rule", "Name", "Technique", "Findings"], [[rid, names[rid].name if rid in names else rid, names[rid].technique if rid in names else "-", str(n)] for rid, n in sorted(rules_fired.items())] or [["-"] * 4], [1.6, 8, 3, 1.6])]})
        app.append({"title": "Appendix D: Limitations", "blocks": [_bullets(LIMITATIONS)]})
    app.append({"title": "Generated Content Disclosure" if executive else "Appendix E: Generated Content Disclosure", "blocks": [_para(ai_text)]})
    if unverified_list and not executive:
        app.append({"title": "Appendix F: Unverified Claims (excluded from the report body)", "blocks": [
            _table(["Claim", "Why unverified"], [[c["display_text"], "; ".join(c["verification_reasons"]) or "-"] for c in unverified_list], [9, 8])]})

    return {
        "mode": mode, "include_unverified": include_unverified, "generated_at": short_ts(now_iso()) + " UTC", "version": version,
        "cover": {
            "title": case["title"], "customer": case["customer"] or "-", "case_id": case["id"], "severity": top["severity"] if top else case["severity"],
            "case_severity": case["severity"], "incident_start": (short_ts(case["incident_start_time"]) + " UTC") if case["incident_start_time"] else ((short_ts(min((f["first_time"] for f in findings if f["first_time"]), default=None)) + " UTC (earliest finding)") if findings else "-"),
            "analyst": case["analyst"] or "-", "confidentiality": "CONFIDENTIAL", "status": "APPROVED" if approved_by else "DRAFT",
            "approved_by": approved_by, "approved_at": approved_at, "report_type": "Executive Summary" if executive else "Technical Forensic Report",
        },
        "sections": sections + app, "disclaimer": DISCLAIMER,
    }
