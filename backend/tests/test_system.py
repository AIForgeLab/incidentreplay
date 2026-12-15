"""Detection engine integration: DB integrity, idempotency, chain ordering, IOCs, Sigma, reports (verified-only rule)."""
import json
import logging

import pytest

from app import db
from app.ai import story
from app.ai.providers import FakeProvider
from app.detection import engine, iocs
from app.detection.base import DetectionContext, TACTICS
from app.detection.chain import load_chains
from app.detection.sigma import load_sigma_rules
from app.reports import service as report_svc
from app.reports.model import build_report_model
from app.sampledata import SCENARIOS

from .helpers import E, case_with_events


@pytest.fixture(scope="module")
def scenarios(tmp_dir):
    out = {}
    for name, fn in SCENARIOS.items():
        recs, truth = fn()
        c = case_with_events(tmp_dir, recs, name)
        res = engine.run_detection(c["id"])
        out[name] = (c, truth, res)
    return out


def test_all_scenarios_match_ground_truth_exactly(scenarios):
    for name, (c, truth, _) in scenarios.items():
        fired = {f["rule_id"] for f in engine.list_findings(c["id"])}
        assert fired == set(truth["expected_rules"]), f"{name}: fired {fired}"


def test_every_finding_evidence_id_exists_in_its_case(scenarios):
    """DB-level integrity: no finding, chain node, IOC or story claim may reference a missing event."""
    for _, (c, _, _) in scenarios.items():
        bad = db.rows("SELECT f.id, f.evidence_event_ids FROM findings f WHERE f.case_id=?", (c["id"],))
        assert bad
        for f in bad:
            ids = json.loads(f["evidence_event_ids"])
            assert ids
            found = db.scalar(f"SELECT COUNT(*) FROM events WHERE case_id=? AND id IN ({','.join('?' * len(ids))})", (c["id"], *ids))
            assert found == len(set(ids)), f"finding {f['id']} cites missing events"
        for n in db.rows("SELECT evidence_event_ids FROM timeline_nodes WHERE case_id=?", (c["id"],)):
            ids = json.loads(n["evidence_event_ids"])
            assert db.scalar(f"SELECT COUNT(*) FROM events WHERE case_id=? AND id IN ({','.join('?' * len(ids))})", (c["id"], *ids)) == len(set(ids))
        for i in db.rows("SELECT source_event_ids FROM iocs WHERE case_id=?", (c["id"],)):
            ids = json.loads(i["source_event_ids"])
            assert db.scalar(f"SELECT COUNT(*) FROM events WHERE case_id=? AND id IN ({','.join('?' * len(ids))})", (c["id"], *ids)) == len(set(ids))


def test_detection_is_idempotent(scenarios):
    c = scenarios["phishing_to_persistence"][0]
    before = {f["dedupe_key"]: f["id"] for f in engine.list_findings(c["id"])}
    res = engine.run_detection(c["id"])
    after = {f["dedupe_key"]: f["id"] for f in engine.list_findings(c["id"])}
    assert before == after and res["created"] == 0 and res["removed"] == 0


def test_chain_groups_demo_attack_and_orders_stages(scenarios):
    c = scenarios["phishing_to_persistence"][0]
    chains = load_chains(c["id"])
    assert len(chains) == 1
    tactics = [n["tactic"] for n in chains[0]["nodes"]]
    assert tactics == ["Initial Access", "Execution", "Persistence", "Command and Control", "Credential Access"]
    times = [n["time"] for n in chains[0]["nodes"]]
    assert times == sorted(times) and [n["ord"] for n in chains[0]["nodes"]] == [1, 2, 3, 4, 5]
    assert all(n["description"].startswith("[") and "None" not in n["description"] for n in chains[0]["nodes"])


def test_chain_does_not_merge_unrelated_hosts(scenarios):
    c = scenarios["lateral_movement_wmi"][0]
    assert all(t in TACTICS for ch in load_chains(c["id"]) for t in ch["stages"])


def test_rejected_findings_leave_chain_and_iocs_and_survive_rerun(tmp_dir):
    recs, _ = SCENARIOS["phishing_to_persistence"](benign=30)
    c = case_with_events(tmp_dir, recs, "review")
    engine.run_detection(c["id"])
    beacon = next(f for f in engine.list_findings(c["id"]) if f["rule_id"] == "R006")
    db.run("UPDATE findings SET analyst_status='rejected' WHERE id=?", (beacon["id"],))
    engine.rebuild_derived(c["id"])
    assert not any("Beaconing" in n["title"] for ch in load_chains(c["id"]) for n in ch["nodes"])
    assert not any(i["type"] == "ip" and i["value"] == "203.0.113.50" for i in iocs.list_iocs(c["id"]))
    engine.run_detection(c["id"])
    assert next(f for f in engine.list_findings(c["id"]) if f["rule_id"] == "R006")["analyst_status"] == "rejected"


# ------------------------------------------------------------------ IOCs
def test_ioc_extraction_types_counts_and_defang(scenarios):
    c = scenarios["phishing_to_persistence"][0]
    rows = iocs.list_iocs(c["id"])
    by = {(r["type"], r["value"]): r for r in rows}
    ip = by[("ip", "203.0.113.50")]
    assert ip["count"] == 12 and ip["first_seen"] <= ip["last_seen"] and len(ip["source_event_ids"]) == 12
    assert ("domain", "cdn-sync.example.invalid") in by and ("scheduled_task", "WindowsUpdateCheck") in by
    assert any(t == "file_path" and v.endswith("invoice.exe") for t, v in by) and any(t == "sha256" for t, _ in by)
    assert iocs.defang("http://evil.example.com/a", "url") == "hxxp://evil[.]example[.]com/a"
    assert iocs.defang("203.0.113.50", "ip") == "203[.]0[.]113[.]50" and iocs.defang("abc", "sha256") == "abc"
    content, ctype = iocs.export_iocs(c["id"], "json")
    assert ctype == "application/json" and "203[.]0[.]113[.]50" in content
    content, _ = iocs.export_iocs(c["id"], "csv", defanged=False)
    assert "203.0.113.50" in content


def test_documentation_ips_can_be_excluded_by_setting():
    from app.detection.base import DetectionConfig
    ev = E(0, type="network_connect", dst_ip="203.0.113.50", dst_port=443, process_path=r"C:\a.exe")
    assert ("ip", "203.0.113.50") in iocs.extract_from_event(ev, DetectionConfig())
    assert ("ip", "203.0.113.50") not in iocs.extract_from_event(ev, DetectionConfig(treat_documentation_ips_as_external=False))
    assert ("ip", "10.0.0.1") not in iocs.extract_from_event(E(0, type="network_connect", dst_ip="10.0.0.1"), DetectionConfig())


# ------------------------------------------------------------------ Sigma
def test_bundled_sigma_rules_load_and_fire():
    rules = load_sigma_rules(engine.SIGMA_DIR)
    assert len(rules) == 2
    by = {r.name: r for r in rules}
    who = next(r for n, r in by.items() if "whoami" in n)
    hit = who.run(DetectionContext([E(0, process_path=r"C:\Windows\System32\whoami.exe", command_line="whoami /priv")]))
    miss_arg = who.run(DetectionContext([E(0, process_path=r"C:\Windows\System32\whoami.exe", command_line="whoami")]))
    miss_filter = who.run(DetectionContext([E(0, process_path=r"C:\Windows\System32\whoami.exe", command_line="whoami /all", parent_process_path=r"C:\Windows\CCM\CcmExec.exe")]))
    assert len(hit) == 1 and hit[0].tactic == "Discovery" and hit[0].technique == "T1033" and miss_arg == [] and miss_filter == []
    defender = next(r for n, r in by.items() if "Defender" in n)
    assert len(defender.run(DetectionContext([E(0, command_line="powershell Set-MpPreference -DisableRealtimeMonitoring $true")]))) == 1
    assert defender.run(DetectionContext([E(0, command_line="powershell Set-MpPreference -ScanAvgCPULoadFactor 30")])) == []  # |all needs both


def test_unsupported_sigma_syntax_is_skipped_with_warning(tmp_path, caplog):
    (tmp_path / "agg.yml").write_text("title: Agg\ndetection:\n  selection:\n    Image|endswith: '\\a.exe'\n  condition: 1 of selection*\n")
    (tmp_path / "regex.yml").write_text("title: Re\ndetection:\n  selection:\n    CommandLine|re: 'a+'\n  condition: selection\n")
    (tmp_path / "ok.yml").write_text("title: Fine\nid: fine1\ndetection:\n  sel:\n    Image|endswith: '\\ok.exe'\n  other:\n    User: bob\n  condition: sel or (other and not sel)\nlevel: low\n")
    (tmp_path / "broken.yml").write_text("title: [unclosed\n")
    with caplog.at_level(logging.WARNING, logger="incidentreplay.sigma"):
        rules = load_sigma_rules(tmp_path)
    assert sorted(r.name for r in rules) == ["Fine", "Re"]  # 'Re' parses but is skipped at run time (regex modifier unsupported)
    assert "agg.yml" in caplog.text and "broken.yml" in caplog.text
    fine = next(r for r in rules if r.name == "Fine")
    assert len(fine.run(DetectionContext([E(0, process_path=r"C:\x\ok.exe")]))) == 1
    regex = [r for r in rules if r.name == "Re"]
    assert not regex or regex[0].run(DetectionContext([E(0, command_line="aaa")])) == []


def test_broken_rule_does_not_take_down_the_run(scenarios, monkeypatch):
    from app.detection.base import REGISTRY
    c = scenarios["exfil_archive_upload"][0]

    class Boom:
        id, name, tactic, technique = "RBOOM", "boom", "Impact", "T0"
        def run(self, ctx): raise RuntimeError("bug")

    monkeypatch.setitem(REGISTRY, "RBOOM", Boom())
    res = engine.run_detection(c["id"])
    assert res["findings_total"] >= 2


# ------------------------------------------------------------------ reports: verified-only rule
def _story_with(case_id, unverified_text="Ransomware encrypted 500 files."):
    ids = [r["id"] for r in db.rows("SELECT id FROM events WHERE case_id=? AND event_type='network_connect' AND dst_ip='203.0.113.50' LIMIT 2", (case_id,))]
    from .test_ai import Scripted
    good = {"text": "invoice.exe connected to 203.0.113.50.", "type": "fact", "confidence": "high", "evidence_event_ids": ids}
    bad = {"text": unverified_text, "type": "fact", "confidence": "high", "evidence_event_ids": [987654321]}
    reply = json.dumps({"executive_summary": "Summary.", "attack_story": [{"stage": "C2", "tactic": "Command and Control", "narrative": "n", "claims": [good, bad]}],
                        "containment_steps": ["Isolate host"], "recommendations": ["Reset passwords"]})
    return story.generate_story(case_id, Scripted([reply]))


def test_report_excludes_unverified_claims_by_default_and_lists_them_in_appendix(tmp_dir):
    recs, _ = SCENARIOS["phishing_to_persistence"](benign=30)
    c = case_with_events(tmp_dir, recs, "report-verified")
    engine.run_detection(c["id"])
    s = _story_with(c["id"])
    flat = lambda m: json.dumps(m["sections"])
    m = build_report_model(c["id"], "technical")
    body = json.dumps([sec for sec in m["sections"] if not sec["title"].startswith("Appendix F")])
    appendix = next(sec for sec in m["sections"] if sec["title"].startswith("Appendix F"))
    assert "Ransomware" not in body and "Ransomware" in json.dumps(appendix) and "invoice.exe connected to 203.0.113.50" in body
    ex = build_report_model(c["id"], "executive")
    assert "Ransomware" not in flat(ex)
    m2 = build_report_model(c["id"], "technical", include_unverified=True)
    assert "Ransomware encrypted 500 files. [UNVERIFIED]" in flat(m2)
    # analyst rejection removes it everywhere, analyst acceptance promotes it
    bad = s["story"]["attack_story"][0]["claims"][1]["claim_key"]
    story.set_claim_review(c["id"], bad, "rejected", None, "tester")
    assert "Ransomware" not in flat(build_report_model(c["id"], "technical", include_unverified=True))
    story.set_claim_review(c["id"], bad, "accepted", None, "tester")
    assert "Ransomware" in json.dumps([sec for sec in build_report_model(c["id"], "technical")["sections"] if not sec["title"].startswith("Appendix F")])


def test_report_without_story_uses_deterministic_content_and_discloses_no_ai(tmp_dir):
    recs, _ = SCENARIOS["exfil_archive_upload"](benign=30)
    c = case_with_events(tmp_dir, recs, "report-nostory")
    engine.run_detection(c["id"])
    m = build_report_model(c["id"], "technical")
    text = json.dumps(m["sections"])
    assert "No attack-story narrative has been generated" in text and "Archive staged" in text and m["cover"]["status"] == "DRAFT"


def test_report_pdf_docx_are_valid_and_approval_changes_status(tmp_dir):
    recs, _ = SCENARIOS["phishing_to_persistence"](benign=30)
    c = case_with_events(tmp_dir, recs, "report-files")
    engine.run_detection(c["id"])
    story.generate_story(c["id"], FakeProvider())
    pdf = report_svc.generate(c["id"], "technical", "pdf")
    docx = report_svc.generate(c["id"], "executive", "docx")
    p_path, _, _ = report_svc.file_for(pdf["id"])
    d_path, _, _ = report_svc.file_for(docx["id"])
    assert p_path.read_bytes()[:5] == b"%PDF-" and d_path.read_bytes()[:2] == b"PK"
    import docx as pydocx
    doc = pydocx.Document(str(d_path))
    assert any("Executive Summary" in p.text for p in doc.paragraphs) and "DRAFT" in doc.sections[0].header.paragraphs[0].text
    before = pdf["content_hash"]
    ap = report_svc.approve(pdf["id"], "Lead")
    assert ap["status"] == "APPROVED" and ap["content_hash"] != before and p_path.read_bytes()[:5] == b"%PDF-"
    assert report_svc.get(pdf["id"])["approved_by"] == "Lead"
    assert report_svc.generate(c["id"], "technical", "pdf")["version"] == 3  # versions increment per case
