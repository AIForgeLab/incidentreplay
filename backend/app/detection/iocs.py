"""IOC extraction from the evidence behind (non-rejected) findings, plus defanged export."""
from __future__ import annotations

import csv
import io
import re

from .. import db
from ..events import events_by_ids
from ..util import dumps, loads
from .base import DetectionConfig, is_external_ip, in_user_writable

URL_RE = re.compile(r"https?://[^\s\"'<>)]+", re.I)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def defang(value: str, ioc_type: str) -> str:
    if ioc_type == "url":
        return re.sub(r"^http", "hxxp", value, flags=re.I).replace(".", "[.]")
    if ioc_type in ("ip", "domain"):
        return value.replace(".", "[.]")
    return value


def extract_from_event(e: dict, cfg: DetectionConfig) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for ip in (e.get("dst_ip"), e.get("src_ip")):
        if ip and is_external_ip(ip, cfg):
            out.append(("ip", ip))
    if e.get("domain") and "." in e["domain"] and not e["domain"].lower().endswith((".local", ".lan", ".internal")):
        out.append(("domain", e["domain"].lower()))
    cmd = e.get("command_line") or ""
    for url in URL_RE.findall(cmd):
        out.append(("url", url.rstrip(".,;")))
    for h, kind in ((e.get("hash_sha256"), "sha256"), (e.get("hash_md5"), "md5")):
        if h:
            out.append((kind, h))
    if e.get("event_type") in ("file_create", "process_create"):
        path = e.get("file_path") if e["event_type"] == "file_create" else e.get("process_path")
        if path and in_user_writable(path) and path.lower().endswith((".exe", ".dll", ".scr", ".js", ".vbs", ".ps1", ".bat", ".cmd", ".hta", ".lnk", ".zip")):
            out.append(("file_path", path))
    if e.get("user") and e["user"].lower() not in ("system", "nt authority\\system", "local service", "network service"):
        out.append(("user", e["user"]))
    if e.get("host") and e["host"] != "unknown":
        out.append(("host", e["host"]))
    if e.get("registry_key") and re.search(r"\\run(once)?\\", e["registry_key"], re.I):
        out.append(("registry_key", e["registry_key"]))
    x = e.get("extra") or {}
    if x.get("task_name"):
        out.append(("scheduled_task", x["task_name"].lstrip("\\")))
    if x.get("service_name"):
        out.append(("service", x["service_name"]))
    return out


def refresh_iocs(case_id: str, cfg: DetectionConfig | None = None) -> int:
    cfg = cfg or DetectionConfig()
    findings = db.rows("SELECT * FROM findings WHERE case_id=? AND analyst_status != 'rejected'", (case_id,))
    event_ids: set[int] = set()
    cmd_findings: list[dict] = []
    for f in findings:
        ids = loads(f["evidence_event_ids"], [])
        event_ids.update(ids)
        cmd = loads(f["entities"], {}).get("command_line")
        if cmd and f["rule_id"] in ("R001", "R004", "R005", "R008"):
            cmd_findings.append({"ids": ids, "cmd": cmd})
    events = events_by_ids(case_id, sorted(event_ids))
    agg: dict[tuple[str, str], dict] = {}

    def add(kind: str, value: str, e: dict) -> None:
        a = agg.setdefault((kind, value), {"ids": [], "times": []})
        a["ids"].append(e["id"])
        if e.get("timestamp"):
            a["times"].append(e["timestamp"])

    for e in events:
        for kind, value in extract_from_event(e, cfg):
            add(kind, value, e)
        if e.get("command_line") and any(e["id"] in cf["ids"] for cf in cmd_findings):
            add("command_line", e["command_line"][:500], e)
    db.run("DELETE FROM iocs WHERE case_id=?", (case_id,))
    rows = []
    for (kind, value), a in agg.items():
        times = sorted(a["times"])
        rows.append((case_id, kind, value, times[0] if times else None, times[-1] if times else None, len(a["ids"]), dumps(sorted(set(a["ids"])))))
    if rows:
        db.many("INSERT INTO iocs (case_id, type, value, first_seen, last_seen, count, source_event_ids) VALUES (?,?,?,?,?,?,?)", rows)
    return len(rows)


def list_iocs(case_id: str, ioc_type: str | None = None) -> list[dict]:
    sql, params = "SELECT * FROM iocs WHERE case_id=?", [case_id]
    if ioc_type:
        sql += " AND type=?"
        params.append(ioc_type)
    out = db.rows(sql + " ORDER BY type, count DESC, value", params)
    for r in out:
        r["source_event_ids"] = loads(r["source_event_ids"], [])
    return out


def export_iocs(case_id: str, fmt: str, defanged: bool = True) -> tuple[str, str]:
    """Returns (content, content_type)."""
    rows = list_iocs(case_id)
    for r in rows:
        r["value"] = defang(r["value"], r["type"]) if defanged else r["value"]
    if fmt == "json":
        return dumps([{k: r[k] for k in ("type", "value", "first_seen", "last_seen", "count", "source_event_ids")} for r in rows]), "application/json"
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["type", "value", "first_seen", "last_seen", "count", "source_event_ids"])
    for r in rows:
        w.writerow([r["type"], r["value"], r["first_seen"], r["last_seen"], r["count"], ";".join(map(str, r["source_event_ids"]))])
    return buf.getvalue(), "text/csv"
