"""End-to-end API tests against a live local server (uses the offline FakeProvider)."""
import json

import pytest

from app.sampledata import phishing_to_persistence

BASE = "/api/v1"


@pytest.fixture(scope="module")
def phishing_case(client):
    recs, _ = phishing_to_persistence(benign=300)
    payload = ("\n".join(json.dumps(r) for r in recs) + "\n").encode()
    s, case = client.post(f"{BASE}/cases", {"title": "API test case", "customer": "Acme", "severity": "high"})
    assert s == 201
    s, up = client.call("POST", f"{BASE}/cases/{case['id']}/evidence", files=[("events.jsonl", payload)])
    assert s == 202 and up["evidence"][0]["parse_status"] == "pending"
    files = client.wait_parsed(case["id"])
    assert files[0]["parse_status"] == "parsed" and files[0]["event_count"] == len(recs)
    return case


def test_health_and_unknown_route(client):
    s, body = client.get(f"{BASE}/health")
    assert s == 200 and body["status"] == "ok"
    s, body = client.get(f"{BASE}/nope")
    assert s == 404 and body["error"]["code"] == "not_found"


def test_case_crud_and_validation(client):
    s, body = client.post(f"{BASE}/cases", {"title": ""})
    assert s == 422 and body["error"]["code"] == "validation_error"
    s, case = client.post(f"{BASE}/cases", {"title": "CRUD", "severity": "low"})
    assert s == 201 and case["status"] == "open"
    s, got = client.patch(f"{BASE}/cases/{case['id']}", {"status": "investigating", "severity": "critical"})
    assert s == 200 and got["status"] == "investigating" and got["severity"] == "critical"
    s, _ = client.patch(f"{BASE}/cases/{case['id']}", {"severity": "bogus"})
    assert s == 422
    s, _ = client.delete(f"{BASE}/cases/{case['id']}")
    assert s == 200
    s, body = client.get(f"{BASE}/cases/{case['id']}")
    assert s == 404


def test_hash_matches_and_event_filters(client, phishing_case):
    cid = phishing_case["id"]
    s, files = client.get(f"{BASE}/cases/{cid}/evidence")
    assert len(files[0]["sha256"]) == 64
    s, res = client.get(f"{BASE}/cases/{cid}/events?event_type=network_connect&q=203.0.113.50&limit=5")
    assert s == 200 and res["total"] == 12 and len(res["items"]) == 5
    s, res = client.get(f"{BASE}/cases/{cid}/events?process_name=powershell&event_type=process_create")
    assert any("-Enc" in (e["command_line"] or "") for e in res["items"])
    s, res = client.get(f"{BASE}/cases/{cid}/events?host=ws-acct-01&limit=3&sort=desc")
    assert res["items"][0]["timestamp"] >= res["items"][-1]["timestamp"]
    s, _ = client.get(f"{BASE}/cases/{cid}/events?start=not-a-date")
    assert s == 400
    s, ev = client.get(f"{BASE}/events/{res['items'][0]['id']}")
    assert s == 200 and ev["raw"]["Computer"] == "WS-ACCT-01"
    s, st = client.get(f"{BASE}/cases/{cid}/events/stats")
    assert st["total"] > 0 and st["histogram"] and {h["key"] for h in st["by_host"]} == {"WS-ACCT-01", "SRV-FILE-01"}


def test_detection_review_chain_iocs(client, phishing_case):
    cid = phishing_case["id"]
    s, res = client.post(f"{BASE}/cases/{cid}/detect")
    assert s == 200 and res["findings_total"] == 5
    s, findings = client.get(f"{BASE}/cases/{cid}/findings")
    assert {f["rule_id"] for f in findings} == {"R001", "R002", "R004", "R006", "R009"}
    s, again = client.post(f"{BASE}/cases/{cid}/detect")  # idempotent
    assert again["findings_total"] == 5 and again["created"] == 0
    # review: reject beaconing, accept PowerShell, edit the persistence title
    by = {f["rule_id"]: f for f in findings}
    s, f = client.patch(f"{BASE}/findings/{by['R006']['id']}", {"analyst_status": "rejected", "who": "tester"})
    assert s == 200 and f["analyst_status"] == "rejected" and f["audit"][0]["who"] == "tester"
    s, f = client.patch(f"{BASE}/findings/{by['R002']['id']}", {"title": "Scheduled task persistence (confirmed)"})
    assert f["analyst_status"] == "edited" and f["events"]
    s, chains = client.get(f"{BASE}/cases/{cid}/chain")
    titles = [n["title"] for c in chains for n in c["nodes"]]
    assert not any("Beaconing" in t for t in titles) and any("confirmed" in t for t in titles)
    s, again = client.post(f"{BASE}/cases/{cid}/detect")  # reviewed findings survive a re-run
    s, findings = client.get(f"{BASE}/cases/{cid}/findings")
    assert next(f for f in findings if f["rule_id"] == "R006")["analyst_status"] == "rejected"
    assert next(f for f in findings if f["rule_id"] == "R002")["title"].endswith("(confirmed)")
    # un-reject so later tests see the full chain
    client.patch(f"{BASE}/findings/{by['R006']['id']}", {"analyst_status": "accepted"})
    s, iocs = client.get(f"{BASE}/cases/{cid}/iocs")
    assert any(i["type"] == "ip" and i["value"] == "203.0.113.50" for i in iocs)
    s, csv_body = client.get(f"{BASE}/cases/{cid}/iocs/export?format=csv", raw=True)
    assert b"203[.]0[.]113[.]50" in csv_body
    s, plain = client.get(f"{BASE}/cases/{cid}/iocs/export?format=csv&defang=0", raw=True)
    assert b"203.0.113.50" in plain


def test_story_citations_copilot_and_review(client, phishing_case):
    cid = phishing_case["id"]
    s, pre = client.get(f"{BASE}/cases/{cid}/ai/preview")
    assert pre["redacted"] and "USER_1" in pre["pseudonyms"] and "jdoe" not in json.dumps(pre["brief"])
    s, st = client.post(f"{BASE}/cases/{cid}/story/generate")
    assert s == 201 and st["version"] == 1
    v = st["verification"]
    assert v["claims_unverified"] == 0 and v["claims_verified"] == v["claims_total"] > 0
    claim = st["story"]["attack_story"][0]["claims"][0]
    assert claim["status"] == "verified" and "jdoe" in json.dumps(st["story"])  # redaction was reversed
    s, _ = client.patch(f"{BASE}/cases/{cid}/story/claims", {"claim_key": claim["claim_key"], "status": "edited", "edited_text": "Analyst-corrected text."})
    assert s == 200
    s, st2 = client.post(f"{BASE}/cases/{cid}/story/generate")  # regenerate: version 2, edit preserved
    assert st2["version"] == 2 and st2["story"]["attack_story"][0]["claims"][0]["display_text"] == "Analyst-corrected text."
    s, ans = client.post(f"{BASE}/cases/{cid}/copilot", {"question": "What is the scope?"})
    assert s == 200 and ans["claims"] and ans["verification"]["claims_unverified"] == 0
    s, _ = client.post(f"{BASE}/cases/{cid}/copilot", {"question": ""})
    assert s == 422


def test_reports_end_to_end(client, phishing_case):
    cid = phishing_case["id"]
    s, prev = client.get(f"{BASE}/cases/{cid}/report/preview?mode=executive")
    assert s == 200 and "DRAFT" in prev["html"] and "<script" not in prev["html"].lower()
    ids = {}
    for mode, fmt in (("executive", "pdf"), ("technical", "pdf"), ("technical", "docx")):
        s, r = client.post(f"{BASE}/cases/{cid}/reports", {"mode": mode, "format": fmt})
        assert s == 201 and r["status"] == "DRAFT"
        ids[(mode, fmt)] = r["id"]
        s, blob = client.get(f"{BASE}/reports/{r['id']}/download", raw=True)
        assert s == 200 and len(blob) > 3000
        assert blob[:4] == (b"%PDF" if fmt == "pdf" else b"PK\x03\x04")
    s, ap = client.post(f"{BASE}/reports/{ids[('technical', 'pdf')]}/approve", {"approved_by": "Lead Analyst"})
    assert s == 200 and ap["status"] == "APPROVED"
    s, again = client.post(f"{BASE}/reports/{ids[('technical', 'pdf')]}/approve", {"approved_by": "Someone"})
    assert s == 409
    s, bad = client.post(f"{BASE}/cases/{cid}/reports", {"mode": "weird"})
    assert s == 422


def test_upload_rejects_empty_and_bad_zip(client):
    s, case = client.post(f"{BASE}/cases", {"title": "Upload edge cases"})
    s, body = client.call("POST", f"{BASE}/cases/{case['id']}/evidence", files=[("evil.zip", b"this is not a zip")])
    # not a real zip: treated as text evidence, never executed
    assert s == 202
    files = client.wait_parsed(case["id"])
    assert files[0]["parse_status"] in ("parsed", "partial", "failed")
    s, body = client.call("POST", f"{BASE}/cases/missing/evidence", files=[("a.txt", b"x")])
    assert s == 404


def test_demo_loader(client):
    s, case = client.post(f"{BASE}/demo/load")
    assert s == 201 and case["counts"]["findings"] == 5 and case["counts"]["events"] > 2000
    s, st = client.get(f"{BASE}/cases/{case['id']}/story")
    assert s == 200 and st["provider"] == "offline"
