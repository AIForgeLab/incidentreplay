"""Report generation, storage, approval and download."""
from __future__ import annotations

import hashlib
from pathlib import Path

from .. import db
from ..config import settings
from ..errors import ApiError, bad_request, not_found
from ..util import dumps, loads, now_iso
from .model import build_report_model
from .render import render_docx, render_html, render_pdf

MODES = ("executive", "technical")
FORMATS = {"pdf": "application/pdf", "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "html": "text/html; charset=utf-8"}


def _write(model: dict, fmt: str, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "pdf":
        render_pdf(model, path)
    elif fmt == "docx":
        render_docx(model, path)
    else:
        path.write_text(render_html(model), encoding="utf-8")


def _hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def preview(case_id: str, mode: str = "technical", include_unverified: bool = False) -> dict:
    if mode not in MODES:
        raise bad_request(f"mode must be one of {', '.join(MODES)}")
    m = build_report_model(case_id, mode, include_unverified)
    return {"html": render_html(m), "status": m["cover"]["status"], "mode": mode}


def generate(case_id: str, mode: str, fmt: str, include_unverified: bool = False) -> dict:
    if mode not in MODES:
        raise bad_request(f"mode must be one of {', '.join(MODES)}")
    if fmt not in FORMATS:
        raise bad_request(f"format must be one of {', '.join(FORMATS)}")
    if not db.row("SELECT id FROM cases WHERE id=?", (case_id,)):
        raise not_found("case")
    version = (db.scalar("SELECT COALESCE(MAX(version), 0) FROM reports WHERE case_id=?", (case_id,)) or 0) + 1
    model = build_report_model(case_id, mode, include_unverified, version=version)
    path = settings.storage_dir / case_id / "reports" / f"report_v{version}_{mode}.{fmt}"
    _write(model, fmt, path)
    rid = db.run("INSERT INTO reports (case_id, version, mode, format, content, content_hash, stored_path, created_at) VALUES (?,?,?,?,?,?,?,?)",
                 (case_id, version, mode, fmt, dumps(model), _hash(path), str(path), now_iso()))
    return get(rid)


def get(report_id: int) -> dict:
    r = db.row("SELECT id, case_id, version, mode, format, content_hash, approved_by, approved_at, created_at FROM reports WHERE id=?", (report_id,))
    if not r:
        raise not_found("report")
    r["status"] = "APPROVED" if r["approved_by"] else "DRAFT"
    return r


def list_reports(case_id: str) -> list[dict]:
    return [get(r["id"]) for r in db.rows("SELECT id FROM reports WHERE case_id=? ORDER BY id DESC", (case_id,))]


def approve(report_id: int, who: str) -> dict:
    who = (who or "").strip()
    if not who:
        raise bad_request("approved_by is required")
    r = db.row("SELECT * FROM reports WHERE id=?", (report_id,))
    if not r:
        raise not_found("report")
    if r["approved_by"]:
        raise ApiError(409, "already_approved", "This report version is already approved.")
    at = now_iso()
    model = loads(r["content"], {})
    model["cover"]["status"], model["cover"]["approved_by"], model["cover"]["approved_at"] = "APPROVED", who, at
    path = Path(r["stored_path"])
    _write(model, r["format"], path)  # re-render so the file itself carries the APPROVED marking
    db.run("UPDATE reports SET approved_by=?, approved_at=?, content=?, content_hash=? WHERE id=?", (who, at, dumps(model), _hash(path), report_id))
    return get(report_id)


def file_for(report_id: int) -> tuple[Path, str, str]:
    r = db.row("SELECT * FROM reports WHERE id=?", (report_id,))
    if not r or not Path(r["stored_path"]).is_file():
        raise not_found("report file")
    return Path(r["stored_path"]), FORMATS[r["format"]], f"IncidentReplay_{r['mode']}_v{r['version']}.{r['format']}"
