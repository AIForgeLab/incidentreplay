"""SQLite access layer (stdlib sqlite3). Thread-local connections, WAL mode.

The schema mirrors the project briefing's data model. Swapping to PostgreSQL later means
replacing this module (and the `?` placeholders) - all SQL lives in service modules.
"""
from __future__ import annotations

import sqlite3
import threading
from pathlib import Path
from typing import Any, Iterable, Sequence

from .config import settings

_local = threading.local()
_override_path: str | None = None

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  customer TEXT,
  severity TEXT NOT NULL DEFAULT 'medium',
  status TEXT NOT NULL DEFAULT 'open',
  incident_start_time TEXT,
  analyst TEXT,
  redact_for_ai INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_files (
  id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  filename TEXT NOT NULL,
  source_type TEXT NOT NULL DEFAULT 'text',
  sha256 TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  parse_status TEXT NOT NULL DEFAULT 'pending',
  parse_error TEXT,
  event_count INTEGER NOT NULL DEFAULT 0,
  uploaded_at TEXT NOT NULL,
  stored_path TEXT NOT NULL,
  parent_evidence_id TEXT
);
CREATE INDEX IF NOT EXISTS ix_evidence_case ON evidence_files(case_id);

CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  evidence_file_id TEXT NOT NULL REFERENCES evidence_files(id) ON DELETE CASCADE,
  timestamp TEXT,
  host TEXT,
  user TEXT,
  event_type TEXT,
  event_code INTEGER,
  process_name TEXT,
  process_path TEXT,
  process_id INTEGER,
  parent_process_name TEXT,
  parent_process_path TEXT,
  parent_process_id INTEGER,
  command_line TEXT,
  file_path TEXT,
  registry_key TEXT,
  src_ip TEXT,
  dst_ip TEXT,
  dst_port INTEGER,
  domain TEXT,
  hash_md5 TEXT,
  hash_sha256 TEXT,
  target_image TEXT,
  extra TEXT,
  raw_json TEXT,
  raw_ref TEXT
);
CREATE INDEX IF NOT EXISTS ix_events_case_ts ON events(case_id, timestamp);
CREATE INDEX IF NOT EXISTS ix_events_case_host ON events(case_id, host);
CREATE INDEX IF NOT EXISTS ix_events_case_type ON events(case_id, event_type);
CREATE INDEX IF NOT EXISTS ix_events_file ON events(evidence_file_id);

CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  rule_id TEXT NOT NULL,
  dedupe_key TEXT NOT NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL,
  confidence TEXT NOT NULL,
  confidence_score REAL NOT NULL DEFAULT 0.5,
  attack_tactic TEXT,
  attack_technique TEXT,
  attack_technique_name TEXT,
  evidence_event_ids TEXT NOT NULL DEFAULT '[]',
  explanation TEXT,
  entities TEXT NOT NULL DEFAULT '{}',
  notes TEXT NOT NULL DEFAULT '[]',
  host TEXT,
  first_time TEXT,
  last_time TEXT,
  analyst_status TEXT NOT NULL DEFAULT 'pending',
  analyst_notes TEXT,
  ai_reasoning TEXT,
  machine_generated INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_findings_case ON findings(case_id);
CREATE UNIQUE INDEX IF NOT EXISTS ux_findings_dedupe ON findings(case_id, dedupe_key);

CREATE TABLE IF NOT EXISTS finding_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  who TEXT NOT NULL,
  at TEXT NOT NULL,
  field TEXT NOT NULL,
  old_value TEXT,
  new_value TEXT
);

CREATE TABLE IF NOT EXISTS timeline_nodes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  chain_id TEXT NOT NULL,
  ord INTEGER NOT NULL,
  time TEXT,
  type TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT,
  tactic TEXT,
  technique TEXT,
  host TEXT,
  finding_id INTEGER,
  evidence_event_ids TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS ix_nodes_case ON timeline_nodes(case_id);

CREATE TABLE IF NOT EXISTS iocs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  type TEXT NOT NULL,
  value TEXT NOT NULL,
  first_seen TEXT,
  last_seen TEXT,
  count INTEGER NOT NULL DEFAULT 1,
  source_event_ids TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS ix_iocs_case ON iocs(case_id);

CREATE TABLE IF NOT EXISTS attack_stories (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  version INTEGER NOT NULL,
  created_at TEXT NOT NULL,
  provider TEXT NOT NULL,
  model TEXT NOT NULL,
  redacted INTEGER NOT NULL,
  verification TEXT NOT NULL,
  story TEXT NOT NULL,
  brief_event_ids TEXT NOT NULL DEFAULT '[]'
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_story_version ON attack_stories(case_id, version);

CREATE TABLE IF NOT EXISTS claim_reviews (
  case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  claim_key TEXT NOT NULL,
  status TEXT NOT NULL,
  edited_text TEXT,
  updated_by TEXT,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (case_id, claim_key)
);

CREATE TABLE IF NOT EXISTS reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  version INTEGER NOT NULL,
  mode TEXT NOT NULL,
  format TEXT NOT NULL,
  content TEXT NOT NULL,
  content_hash TEXT,
  stored_path TEXT,
  approved_by TEXT,
  approved_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ai_calls (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id TEXT,
  at TEXT NOT NULL,
  kind TEXT NOT NULL,
  provider TEXT NOT NULL,
  model TEXT NOT NULL,
  redacted INTEGER NOT NULL,
  input_tokens INTEGER NOT NULL DEFAULT 0,
  output_tokens INTEGER NOT NULL DEFAULT 0,
  ok INTEGER NOT NULL DEFAULT 1
);
"""


def configure(path: str | Path | None) -> None:
    """Point the data layer at a database file (creating schema). Used by app startup and tests."""
    global _override_path
    _override_path = str(path) if path else None
    init_schema()


def current_path() -> str:
    return _override_path or settings.db_path


def conn() -> sqlite3.Connection:
    path = current_path()
    c = getattr(_local, "conn", None)
    if c is None or getattr(_local, "path", None) != path:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        c = sqlite3.connect(path, timeout=30, check_same_thread=False)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys=ON")
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA synchronous=NORMAL")
        _local.conn = c
        _local.path = path
    return c


def init_schema() -> None:
    c = conn()
    c.executescript(SCHEMA)
    c.commit()


def rows(sql: str, params: Sequence[Any] | dict = ()) -> list[dict]:
    return [dict(r) for r in conn().execute(sql, params).fetchall()]


def row(sql: str, params: Sequence[Any] | dict = ()) -> dict | None:
    r = conn().execute(sql, params).fetchone()
    return dict(r) if r else None


def scalar(sql: str, params: Sequence[Any] | dict = ()) -> Any:
    r = conn().execute(sql, params).fetchone()
    return r[0] if r else None


def run(sql: str, params: Sequence[Any] | dict = ()) -> int:
    c = conn()
    cur = c.execute(sql, params)
    c.commit()
    return cur.lastrowid or 0


def many(sql: str, seq: Iterable[Sequence[Any] | dict]) -> None:
    c = conn()
    c.executemany(sql, list(seq))
    c.commit()
