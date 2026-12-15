# Architecture

```mermaid
flowchart LR
  U[Analyst browser: static HTML/JS] -->|/api/v1| A[Starlette API]
  A --> I[Ingest: stream upload, SHA-256, safe zip]
  I --> P[Parsers: json, jsonl, csv, text, xml, evtx*]
  P --> N[(SQLite: normalized events)]
  N --> D[Detection engine: rules R001-R009 + Sigma subset]
  D --> F[(Findings, chain, IOCs)]
  F --> B[Brief builder + redaction]
  B --> L{Narrative: built-in offline engine (default) or optional LLM}
  L --> V[Citation verifier]
  V --> S[(Stories, claim reviews)]
  S --> R[Report model: verified claims only]
  F --> R
  R --> O[HTML / PDF / DOCX]
```
\* `.evtx` needs the optional `python-evtx` package.

## Design decisions
- **Rules decide, the engine explains.** Findings come only from `backend/app/detection`. The offline narrative engine (`backend/app/ai/narrative.py`) turns findings, chain, IOCs and cited events into prose; an optional external LLM sees the same brief, never the whole log.
- **Citation IDs** are the integer primary key of the stored normalized event (`[E123]`). The verifier checks existence in the case, that facts have citations, that cited events were in the brief, and that entities named in a claim appear in the cited events. Failures are marked `unverified`; ungrounded facts are downgraded to inference/low.
- **Idempotent detection.** Findings are keyed by `dedupe_key`; analyst-reviewed findings are never overwritten.
- **Reports use verified data only.** Unverified claims are excluded from the body and listed in an appendix unless explicitly included.
- **Safety.** XML parsing has XXE disabled; zip extraction flattens names and caps file count, size and ratio; the API key lives only in the environment; AI call logs store token counts only.
- **Substitutions.** Starlette instead of FastAPI, stdlib `sqlite3` instead of SQLAlchemy/Alembic, stdlib `urllib` instead of the Anthropic SDK, ReportLab instead of WeasyPrint, static HTML/JS instead of Next.js. The reason was an offline build environment; each can be swapped in behind the same module boundaries.
