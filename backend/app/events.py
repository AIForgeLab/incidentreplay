"""Event queries: filtering, pagination, stats."""
from __future__ import annotations

from typing import Any

from . import db
from .errors import bad_request
from .parsers import parse_ts
from .util import loads

LIST_COLUMNS = (
    "id, case_id, evidence_file_id, timestamp, host, user, event_type, event_code, process_name, process_path, "
    "process_id, parent_process_name, parent_process_path, parent_process_id, command_line, file_path, registry_key, "
    "src_ip, dst_ip, dst_port, domain, hash_md5, hash_sha256, target_image, extra, raw_ref"
)


def _like(s: str) -> str:
    return "%" + s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def to_event(r: dict, raw: bool = False) -> dict:
    r = dict(r)
    r["extra"] = loads(r.get("extra"), {}) or {}
    if raw:
        r["raw"] = loads(r.pop("raw_json", None), None)
    else:
        r.pop("raw_json", None)
    return r


def build_filter(case_id: str, q: dict[str, str]) -> tuple[str, list[Any]]:
    where = ["case_id = ?"]
    params: list[Any] = [case_id]
    if q.get("start"):
        ts = parse_ts(q["start"])
        if not ts:
            raise bad_request("invalid 'start' timestamp")
        where.append("timestamp >= ?")
        params.append(ts)
    if q.get("end"):
        ts = parse_ts(q["end"])
        if not ts:
            raise bad_request("invalid 'end' timestamp")
        where.append("timestamp <= ?")
        params.append(ts)
    if q.get("host"):
        hosts = [h for h in q["host"].split(",") if h]
        where.append(f"host COLLATE NOCASE IN ({','.join('?' * len(hosts))})")
        params += hosts
    if q.get("user"):
        where.append("user LIKE ? ESCAPE '\\'")
        params.append(_like(q["user"]))
    if q.get("event_type"):
        types = [t for t in q["event_type"].split(",") if t]
        where.append(f"event_type IN ({','.join('?' * len(types))})")
        params += types
    if q.get("event_code"):
        codes = [int(c) for c in q["event_code"].split(",") if c.strip().isdigit()]
        if codes:
            where.append(f"event_code IN ({','.join('?' * len(codes))})")
            params += codes
    if q.get("process_name"):
        where.append("(process_name LIKE ? ESCAPE '\\' OR parent_process_name LIKE ? ESCAPE '\\')")
        params += [_like(q["process_name"])] * 2
    if q.get("ip"):
        where.append("(src_ip = ? OR dst_ip = ?)")
        params += [q["ip"], q["ip"]]
    if q.get("ids"):
        ids = [int(i) for i in q["ids"].split(",") if i.strip().isdigit()][:2000]
        where.append(f"id IN ({','.join('?' * len(ids))})" if ids else "0")
        params += ids
    if q.get("q"):
        like = _like(q["q"])
        cols = ["command_line", "file_path", "domain", "process_path", "registry_key", "dst_ip", "src_ip", "user", "target_image", "extra"]
        where.append("(" + " OR ".join(f"{c} LIKE ? ESCAPE '\\'" for c in cols) + ")")
        params += [like] * len(cols)
    return " AND ".join(where), params


def query_events(case_id: str, q: dict[str, str]) -> dict:
    where, params = build_filter(case_id, q)
    try:
        limit = max(1, min(int(q.get("limit", 100)), 1000))
        offset = max(0, int(q.get("offset", 0)))
    except ValueError as exc:
        raise bad_request("limit/offset must be integers") from exc
    direction = "DESC" if q.get("sort", "asc").lower() == "desc" else "ASC"
    total = db.scalar(f"SELECT COUNT(*) FROM events WHERE {where}", params)
    items = db.rows(
        f"SELECT {LIST_COLUMNS} FROM events WHERE {where} "
        f"ORDER BY timestamp IS NULL, timestamp {direction}, id {direction} LIMIT ? OFFSET ?",
        params + [limit, offset],
    )
    return {"items": [to_event(i) for i in items], "total": total, "limit": limit, "offset": offset}


def get_event(event_id: int) -> dict | None:
    r = db.row("SELECT * FROM events WHERE id=?", (event_id,))
    return to_event(r, raw=True) if r else None


def events_by_ids(case_id: str, ids: list[int]) -> list[dict]:
    if not ids:
        return []
    out: list[dict] = []
    for i in range(0, len(ids), 500):
        chunk = ids[i : i + 500]
        out += db.rows(
            f"SELECT {LIST_COLUMNS} FROM events WHERE case_id=? AND id IN ({','.join('?' * len(chunk))})",
            [case_id] + chunk,
        )
    out.sort(key=lambda r: (r["timestamp"] is None, r["timestamp"] or "", r["id"]))
    return [to_event(r) for r in out]


def stats(case_id: str, q: dict[str, str] | None = None) -> dict:
    q = q or {}
    where, params = build_filter(case_id, {k: v for k, v in q.items() if k in ("host", "user", "event_type", "q", "process_name", "ip")})
    by = lambda col: db.rows(  # noqa: E731
        f"SELECT {col} AS key, COUNT(*) AS count FROM events WHERE {where} GROUP BY {col} ORDER BY count DESC LIMIT 50", params
    )
    span = db.row(f"SELECT MIN(timestamp) AS first, MAX(timestamp) AS last, COUNT(*) AS total FROM events WHERE {where}", params) or {}
    buckets: list[dict] = []
    bucket_seconds = 60
    if span.get("first") and span.get("last"):
        t0 = db.scalar("SELECT CAST(strftime('%s', ?) AS INTEGER)", (span["first"],))
        t1 = db.scalar("SELECT CAST(strftime('%s', ?) AS INTEGER)", (span["last"],))
        width = max(t1 - t0, 1)
        for cand in (60, 300, 900, 3600, 6 * 3600, 86400, 7 * 86400):
            bucket_seconds = cand
            if width / cand <= 150:
                break
        rows = db.rows(
            f"SELECT (CAST(strftime('%s', timestamp) AS INTEGER) / {bucket_seconds}) * {bucket_seconds} AS t, COUNT(*) AS count "
            f"FROM events WHERE {where} AND timestamp IS NOT NULL GROUP BY t ORDER BY t",
            params,
        )
        buckets = [{"t": r["t"], "count": r["count"]} for r in rows]
    return {
        "total": span.get("total", 0), "first": span.get("first"), "last": span.get("last"),
        "by_host": by("host"), "by_user": by("user"), "by_event_type": by("event_type"),
        "bucket_seconds": bucket_seconds, "histogram": buckets,
    }
