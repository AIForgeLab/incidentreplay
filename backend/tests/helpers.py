import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app import cases, db, ingest
from app.detection.base import DetectionConfig, DetectionContext

T0 = datetime(2026, 3, 14, 9, 0, 0, tzinfo=timezone.utc)
_counter = {"n": 0}


def ts(seconds: float = 0) -> str:
    return (T0 + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def E(seconds: float = 0, type: str = "process_create", host: str = "H1", **kw) -> dict:
    """In-memory normalized event for rule tests (no DB)."""
    _counter["n"] += 1
    ev = {"id": _counter["n"], "timestamp": ts(seconds), "host": host, "user": "CORP\\jdoe", "event_type": type, "event_code": None,
          "process_name": None, "process_path": None, "process_id": None, "parent_process_name": None, "parent_process_path": None,
          "parent_process_id": None, "command_line": None, "file_path": None, "registry_key": None, "src_ip": None, "dst_ip": None,
          "dst_port": None, "domain": None, "hash_md5": None, "hash_sha256": None, "target_image": None, "extra": {}, "evidence_file_id": "f1"}
    ev.update(kw)
    if ev["process_path"] and not ev["process_name"]:
        ev["process_name"] = ev["process_path"].split("\\")[-1]
    if ev["parent_process_path"] and not ev["parent_process_name"]:
        ev["parent_process_name"] = ev["parent_process_path"].split("\\")[-1]
    return ev


def ctx(events: list[dict], **cfg) -> DetectionContext:
    return DetectionContext(events, DetectionConfig(**cfg) if cfg else None)


def run_rule(rule_id: str, events: list[dict], **cfg):
    from app.detection.base import REGISTRY
    import app.detection.rules  # noqa: F401
    return REGISTRY[rule_id].run(ctx(events, **cfg))


def case_with_events(tmp_dir: Path, records: list[dict], title: str = "t", filename: str = "events.jsonl") -> dict:
    case = cases.create_case(cases.CaseCreate(title=title))
    p = tmp_dir / f"{case['id']}_{filename}"
    p.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
    for rec in ingest.register_upload(case["id"], p, ingest.sha256_file(p), p.stat().st_size, filename):
        ingest.parse_evidence(rec["id"])
    return case


def event_ids(case_id: str) -> list[int]:
    return [r["id"] for r in db.rows("SELECT id FROM events WHERE case_id=? ORDER BY id", (case_id,))]
