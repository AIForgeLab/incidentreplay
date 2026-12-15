# IncidentReplay

IncidentReplay reconstructs security incidents from logs and telemetry into an evidence-backed attack story, response plan, and professional forensic report.

An analyst uploads exported Windows logs. The system hashes and normalizes them, runs deterministic detections mapped to MITRE ATT&CK, has a **built-in narrative engine** write an attack story in which **every claim cites stored event IDs that code then verifies**, and exports a PDF or DOCX report after analyst approval. **No API key, no AI service and no network are needed.**

**Principles:** rules decide, the engine explains · every claim cites real events · Fact vs Inference with Low/Medium/High confidence · the analyst reviews everything · offline analysis · synthetic or public data only · no promise of guaranteed detection or legal conclusions.

## Quick start
```bash
cd backend
pip install -r requirements.txt
uvicorn app.main:app --port 8000
# open http://localhost:8000  ->  "Try demo case"
```
## How the "AI-like" parts work without AI
The story and the *Ask the Case* assistant are produced by `backend/app/ai/narrative.py`, a deterministic engine:
- **Knowledge base:** each MITRE ATT&CK technique has a plain-English explanation, why it matters, containment, a recommendation and an open question.
- **Story composer:** orders findings in time, adds relative timing ("53 seconds after the previous step"), names well-known intrusion patterns (always labelled *inference*), and writes the executive summary, root cause, scope, containment, recommendations and open questions.
- **Question answering:** scores the question against intents (entry point, scope, accounts, timeline, IOCs, persistence, C2, exfiltration, lateral movement, next steps, severity, ATT&CK, confidence) and falls back to looking up any host, user, process, IP or file named in the question.
- Same input gives the same output. Every fact reuses text the detection rules derived from the cited events, and the citation verifier checks it exactly as it would check model output.

**Optional:** an external LLM can still be plugged in (opt-in only): `LLM_PROVIDER=claude` + `ANTHROPIC_API_KEY`, or `LLM_PROVIDER=gemini` / `nvidia` / `openai_compat` + `LLM_API_KEY`. See `.env.example`. Redaction and *Preview what is sent* appear only when a remote provider is active.

## What is in the box
| Area | Details |
|---|---|
| Ingest | Streamed upload with SHA-256, safe ZIP extraction, partial-parse tolerance; JSON, JSONL, CSV, text, Sysmon/Windows XML; `.evtx` with optional `python-evtx` |
| Detections | R001 encoded PowerShell, R002 persistence, R003 local admin, R004 credential access, R005 lateral movement, R006 beaconing, R007 exfiltration, R008 defense impairment, R009 initial access; plus a limited Sigma subset |
| Reconstruction | Timeline, attack chain (by process lineage and shared indicators), IOCs with defang on export |
| Narrative | Offline narrative engine for the story and *Ask the Case* assistant, citation verifier, per-claim analyst review that survives regeneration; optional external LLM |
| Reports | Executive and Technical, HTML/PDF/DOCX, DRAFT watermark until approved |
| UI | Landing page, cases, evidence, timeline, detections, IOCs, story, copilot, report, three-pane replay view; dark/light, keyboard shortcuts (`/`, `j`/`k`) |

## Tests, evaluation
```bash
cd backend && python -m pytest -q            # 117 tests
python -m mypy app --ignore-missing-imports
python scripts/evaluate.py --write ../docs/detection_accuracy.md
python scripts/generate_sample.py            # writes ../sample_data
python scripts/evaluate_public.py --dataset <EVTX-ATTACK-SAMPLES> --write ../docs/public_dataset_accuracy.md
```
**Demo video:** [docs/demo/incidentreplay_demo.mp4](docs/demo/incidentreplay_demo.mp4) (3 min, captioned). Re-record it against a running server with `pip install playwright`, `python -m playwright install ffmpeg`, then `python scripts/record_demo.py` (uses the installed Microsoft Edge).

See [docs/detection_accuracy.md](docs/detection_accuracy.md) for results **and the tuning disclosure**, [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md).

## Deviations from the original briefing (and why)
This was built in an environment without package installs, so these were substituted. Each sits behind a module boundary and can be swapped back:
| Briefing | Used here |
|---|---|
| FastAPI | Starlette |
| SQLAlchemy / Alembic | stdlib `sqlite3` with a schema in `db.py` |
| Claude API for the story | built-in offline narrative engine (Claude/Gemini/NVIDIA optional via stdlib `urllib`) |
| WeasyPrint | ReportLab (pure Python, installs reliably on Windows) |
| Next.js | static HTML/JS served by the API (no build step) |
| python-evtx (required) | optional; `.evtx` files are marked failed with a clear message if it is missing |

## Limitations
- The optional remote LLM providers are unit-tested against a fake server only.
- The offline engine's wording comes from templates, so it is consistent but less varied than a language model.
- On the public EVTX-ATTACK-SAMPLES dataset all 278 `.evtx` files parse, but only **12 of 261 (5%)** are detected with their expected ATT&CK tactic: rule coverage is narrow. See [docs/detection_accuracy.md](docs/detection_accuracy.md).
- Detection results on synthetic data are a regression check, not a benchmark; thresholds were tuned once after a false positive (disclosed in the accuracy doc).
- Single-user, local only. No auth. Do not expose it to a network.
- Out of scope by design: EDR agent, real-time streaming, malware sandbox, autonomous remediation, multi-cloud, deep PCAP analysis.

## Roadmap
Close the coverage gaps found on EVTX-ATTACK-SAMPLES (privilege escalation, Kerberos/DC credential access, defence evasion) and validate on OTRF Security-Datasets, broader Sigma support, auth and multi-analyst audit, Linux/macOS log sources.

Licensed MIT.
