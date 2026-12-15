"""Case CRUD + summary counts."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, field_validator

from . import db
from .errors import not_found
from .ingest import remove_case_storage
from .parsers import parse_ts
from .util import new_id, now_iso

Severity = Literal["low", "medium", "high", "critical"]
Status = Literal["open", "investigating", "closed"]


class CaseCreate(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    customer: str | None = Field(default=None, max_length=200)
    severity: Severity = "medium"
    status: Status = "open"
    incident_start_time: str | None = None
    analyst: str | None = Field(default=None, max_length=120)
    redact_for_ai: bool = True

    @field_validator("incident_start_time")
    @classmethod
    def _ts(cls, v: str | None) -> str | None:
        if v in (None, ""):
            return None
        parsed = parse_ts(v)
        if not parsed:
            raise ValueError("incident_start_time must be an ISO-8601 timestamp")
        return parsed


class CasePatch(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=200)
    customer: str | None = None
    severity: Severity | None = None
    status: Status | None = None
    incident_start_time: str | None = None
    analyst: str | None = None
    redact_for_ai: bool | None = None

    @field_validator("incident_start_time")
    @classmethod
    def _ts(cls, v: str | None) -> str | None:
        if v in (None, ""):
            return None
        parsed = parse_ts(v)
        if not parsed:
            raise ValueError("incident_start_time must be an ISO-8601 timestamp")
        return parsed


def with_counts(c: dict) -> dict:
    cid = c["id"]
    c["redact_for_ai"] = bool(c["redact_for_ai"])
    c["counts"] = {
        "files": db.scalar("SELECT COUNT(*) FROM evidence_files WHERE case_id=? AND source_type != 'zip'", (cid,)),
        "events": db.scalar("SELECT COUNT(*) FROM events WHERE case_id=?", (cid,)),
        "hosts": db.scalar("SELECT COUNT(DISTINCT host) FROM events WHERE case_id=?", (cid,)),
        "users": db.scalar("SELECT COUNT(DISTINCT user) FROM events WHERE case_id=? AND user IS NOT NULL", (cid,)),
        "findings": db.scalar("SELECT COUNT(*) FROM findings WHERE case_id=? AND analyst_status != 'rejected'", (cid,)),
    }
    return c


def create_case(data: CaseCreate) -> dict:
    cid, now = new_id(), now_iso()
    db.run(
        "INSERT INTO cases (id, title, customer, severity, status, incident_start_time, analyst, redact_for_ai, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (cid, data.title, data.customer, data.severity, data.status, data.incident_start_time, data.analyst, int(data.redact_for_ai), now, now),
    )
    return get_case(cid)


def get_case(case_id: str) -> dict:
    c = db.row("SELECT * FROM cases WHERE id=?", (case_id,))
    if not c:
        raise not_found("case")
    return with_counts(c)


def list_cases() -> list[dict]:
    return [with_counts(c) for c in db.rows("SELECT * FROM cases ORDER BY created_at DESC")]


def patch_case(case_id: str, data: CasePatch) -> dict:
    get_case(case_id)
    changes = data.model_dump(exclude_unset=True)
    if "redact_for_ai" in changes:
        changes["redact_for_ai"] = int(bool(changes["redact_for_ai"]))
    if changes:
        sets = ", ".join(f"{k}=?" for k in changes)
        db.run(f"UPDATE cases SET {sets}, updated_at=? WHERE id=?", [*changes.values(), now_iso(), case_id])
    return get_case(case_id)


def delete_case(case_id: str) -> None:
    get_case(case_id)
    db.run("DELETE FROM cases WHERE id=?", (case_id,))
    remove_case_storage(case_id)
