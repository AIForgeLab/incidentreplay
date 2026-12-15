"""One-click demo case: parse the synthetic phishing scenario, run detection, generate the story.

Works offline: unless a remote LLM is explicitly configured with a key, the built-in narrative engine is used.
"""
from __future__ import annotations

from . import cases, db, ingest
from .ai.providers import FakeProvider, get_provider
from .ai.story import generate_story
from .config import SAMPLE_DATA, settings
from .detection.engine import run_detection
from .sampledata import write_scenario

DEMO_TITLE = "Demo: Phishing to Persistence"


def load_demo_case(with_story: bool = True) -> dict:
    path = SAMPLE_DATA / "phishing_to_persistence" / "events.jsonl"
    if not path.is_file():
        path = write_scenario("phishing_to_persistence", SAMPLE_DATA)
    case = cases.create_case(cases.CaseCreate(
        title=DEMO_TITLE, customer="Acme Corp (synthetic)", severity="high", status="investigating", analyst="Demo Analyst",
        incident_start_time="2026-03-14T09:12:00Z"))
    for ev in ingest.register_upload(case["id"], _copy_into_case(case["id"], path), ingest.sha256_file(path), path.stat().st_size, "events.jsonl"):
        ingest.parse_evidence(ev["id"])
    run_detection(case["id"])
    if with_story:
        provider = get_provider() if settings.llm_key_configured else FakeProvider()
        generate_story(case["id"], provider)
    return cases.get_case(case["id"])


def _copy_into_case(case_id: str, src):
    import shutil
    dest = ingest.case_dir(case_id) / f"demo_{src.name}"
    shutil.copyfile(src, dest)
    return dest


_ = db  # keep import for type checkers
