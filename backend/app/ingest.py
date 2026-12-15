"""Evidence ingestion: streaming SHA-256 hashing, safe ZIP extraction, parsing and bulk insert."""
from __future__ import annotations

import hashlib
import shutil
import zipfile
from pathlib import Path
from typing import BinaryIO

from . import db
from .config import settings
from .errors import ApiError
from .parsers import READERS, ParserUnavailable, detect_format, flatten, map_record, map_text_line, raw_dumps
from .util import dumps, new_id, now_iso, safe_filename

CHUNK = 1024 * 1024
BATCH = 1000

EVENT_COLUMNS = [
    "case_id", "evidence_file_id", "timestamp", "host", "user", "event_type", "event_code",
    "process_name", "process_path", "process_id", "parent_process_name", "parent_process_path",
    "parent_process_id", "command_line", "file_path", "registry_key", "src_ip", "dst_ip", "dst_port",
    "domain", "hash_md5", "hash_sha256", "target_image", "extra", "raw_json", "raw_ref",
]
INSERT_SQL = f"INSERT INTO events ({', '.join(EVENT_COLUMNS)}) VALUES ({', '.join(':' + c for c in EVENT_COLUMNS)})"


# ----------------------------------------------------------------------------- hashing
def sha256_stream(fh: BinaryIO) -> tuple[str, int]:
    h = hashlib.sha256()
    n = 0
    while chunk := fh.read(CHUNK):
        h.update(chunk)
        n += len(chunk)
    return h.hexdigest(), n


def sha256_file(path: Path) -> str:
    with open(path, "rb") as fh:
        return sha256_stream(fh)[0]


# ----------------------------------------------------------------------------- storage
def case_dir(case_id: str) -> Path:
    d = settings.storage_dir / case_id
    d.mkdir(parents=True, exist_ok=True)
    return d


async def save_upload_stream(case_id: str, upload) -> tuple[Path, str, int, str]:
    """Stream a Starlette UploadFile to disk while hashing. Enforces the size limit."""
    name = safe_filename(upload.filename or "upload")
    dest = case_dir(case_id) / f"{new_id()[:8]}_{name}"
    h = hashlib.sha256()
    size = 0
    limit = settings.max_upload_bytes
    try:
        with open(dest, "wb") as out:
            while True:
                chunk = await upload.read(CHUNK)
                if not chunk:
                    break
                size += len(chunk)
                if size > limit:
                    raise ApiError(413, "file_too_large", f"{name} exceeds the {limit // (1024 * 1024)} MB upload limit")
                h.update(chunk)
                out.write(chunk)
    except Exception:
        dest.unlink(missing_ok=True)
        raise
    return dest, h.hexdigest(), size, name


def safe_extract_zip(zip_path: Path, dest_dir: Path) -> list[tuple[Path, str]]:
    """Extract a ZIP defensively. Returns [(path, display_name)].

    Protections: member names are flattened (no path traversal / zip-slip), file-count and total-size
    caps are enforced on bytes actually written (not just header claims), per-member compression
    ratio is capped (zip bomb), encrypted members and nested archives are skipped.
    """
    max_files, max_total, max_ratio = settings.zip_max_files, settings.zip_max_total_bytes, settings.zip_max_ratio
    out: list[tuple[Path, str]] = []
    dest_dir.mkdir(parents=True, exist_ok=True)
    root = dest_dir.resolve()
    try:
        zf = zipfile.ZipFile(zip_path)
    except zipfile.BadZipFile as exc:
        raise ApiError(400, "bad_zip", f"not a valid ZIP file: {exc}") from exc
    with zf:
        members = [m for m in zf.infolist() if not m.is_dir()]
        if len(members) > max_files:
            raise ApiError(400, "zip_too_many_files", f"ZIP contains {len(members)} files (limit {max_files})")
        if sum(m.file_size for m in members) > max_total:
            raise ApiError(400, "zip_too_large", "ZIP uncompressed size exceeds the configured limit")
        total = 0
        for m in members:
            if m.flag_bits & 0x1:
                continue  # encrypted
            if m.filename.lower().endswith((".zip", ".7z", ".rar", ".gz", ".tar")):
                continue  # nested archives are not recursed
            if m.compress_size and m.file_size / max(m.compress_size, 1) > max_ratio and m.file_size > 10 * CHUNK:
                raise ApiError(400, "zip_bomb", f"{m.filename}: suspicious compression ratio")
            flat = safe_filename(m.filename.replace("\\", "/").replace("/", "__"))
            target = (dest_dir / f"{new_id()[:6]}_{flat}").resolve()
            if root not in target.parents:  # belt and braces against traversal
                raise ApiError(400, "zip_slip", f"{m.filename}: unsafe path")
            written = 0
            with zf.open(m) as src, open(target, "wb") as dst:
                while chunk := src.read(CHUNK):
                    written += len(chunk)
                    total += len(chunk)
                    if total > max_total or written > settings.max_upload_bytes:
                        dst.close()
                        target.unlink(missing_ok=True)
                        raise ApiError(400, "zip_too_large", "ZIP extraction exceeded the size limit")
                    dst.write(chunk)
            out.append((target, flat))
    return out


# ----------------------------------------------------------------------------- records
def register_file(case_id: str, path: Path, filename: str, sha256: str, size: int, parent: str | None = None) -> dict:
    fid = new_id()
    is_zip = filename.lower().endswith(".zip") and zipfile.is_zipfile(path)
    fmt = "zip" if is_zip else detect_format(path, filename)
    source = {"zip": "zip", "json": "json", "csv": "csv", "text": "text", "xml": "security_evtx", "evtx": "security_evtx"}[fmt]
    db.run(
        "INSERT INTO evidence_files (id, case_id, filename, source_type, sha256, size_bytes, parse_status, event_count, uploaded_at, stored_path, parent_evidence_id) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (fid, case_id, filename, source, sha256, size, "pending" if not is_zip else "parsed", 0, now_iso(), str(path), parent),
    )
    return db.row("SELECT * FROM evidence_files WHERE id=?", (fid,))  # type: ignore[return-value]


def register_upload(case_id: str, path: Path, sha256: str, size: int, filename: str) -> list[dict]:
    """Register an uploaded file (expanding ZIPs). Returns the evidence rows that need parsing."""
    top = register_file(case_id, path, filename, sha256, size)
    if top["source_type"] != "zip":
        return [top]
    extracted = safe_extract_zip(path, case_dir(case_id) / f"zip_{top['id'][:8]}")
    to_parse = []
    for p, name in extracted:
        rec = register_file(case_id, p, name, sha256_file(p), p.stat().st_size, parent=top["id"])
        to_parse.append(rec)
    return to_parse


# ----------------------------------------------------------------------------- parsing
def parse_evidence(evidence_id: str) -> dict:
    """Parse one evidence file into NormalizedEvent rows. Safe to call from a background thread."""
    ev = db.row("SELECT * FROM evidence_files WHERE id=?", (evidence_id,))
    if not ev:
        return {}
    path = Path(ev["stored_path"])
    case_id = ev["case_id"]
    total = ok = bad = 0
    errors: list[str] = []
    batch: list[dict] = []
    source_type = ev["source_type"]
    fmt = detect_format(path, ev["filename"])

    def flush() -> None:
        nonlocal batch
        if batch:
            db.many(INSERT_SQL, batch)
            batch = []

    def finish(status: str, error: str | None) -> dict:
        db.run(
            "UPDATE evidence_files SET parse_status=?, parse_error=?, event_count=?, source_type=? WHERE id=?",
            (status, error, ok, source_type, evidence_id),
        )
        return db.row("SELECT * FROM evidence_files WHERE id=?", (evidence_id,))  # type: ignore[return-value]

    try:
        reader = READERS[fmt](path)
        for idx, rec, err in reader:
            total += 1
            if err or rec is None:
                bad += 1
                if len(errors) < 5:
                    errors.append(err or "unreadable record")
                continue
            try:
                if fmt == "text":
                    event = map_text_line(rec["message"])
                else:
                    flat = flatten(rec)
                    event = map_record(flat)
                    if fmt in ("xml", "evtx") and ok == 0:
                        chan = f"{rec.get('Channel', '')} {rec.get('Provider', '')}".lower()
                        source_type = "sysmon_evtx" if "sysmon" in chan else "security_evtx"
                event["host"] = event["host"] or "unknown"
                event["extra"] = dumps(event["extra"]) if event.get("extra") else None
                event.update(case_id=case_id, evidence_file_id=evidence_id, raw_json=raw_dumps(rec), raw_ref=f"{ev['filename']}#{idx}")
                batch.append({c: event.get(c) for c in EVENT_COLUMNS})
                ok += 1
            except Exception as exc:  # one bad record must not fail the file
                bad += 1
                if len(errors) < 5:
                    errors.append(f"record {idx}: {exc}")
            if len(batch) >= BATCH:
                flush()
        flush()
    except ParserUnavailable as exc:
        flush()
        return finish("failed", str(exc))
    except Exception as exc:
        flush()
        return finish("failed" if ok == 0 else "partial", f"{type(exc).__name__}: {exc}")

    summary = None
    if bad:
        summary = f"{bad} of {total} records could not be parsed. e.g. " + "; ".join(errors[:3])
    if ok == 0:
        return finish("failed", summary or "no events found in file")
    return finish("partial" if bad else "parsed", summary)


def remove_case_storage(case_id: str) -> None:
    shutil.rmtree(settings.storage_dir / case_id, ignore_errors=True)
