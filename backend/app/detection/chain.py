"""Attack-chain builder: groups related findings and orders them into stages (facts-only descriptions)."""
from __future__ import annotations

from collections import defaultdict
from typing import Any

from .. import db
from ..util import dumps, loads
from .base import TACTICS, DetectionContext

SYSTEM_PROCS = {"explorer.exe", "services.exe", "svchost.exe", "wininit.exe", "winlogon.exe", "lsass.exe", "system", "smss.exe",
                "csrss.exe", "userinit.exe", "taskeng.exe", "taskhostw.exe", "cmd.exe", "conhost.exe"}


def tactic_rank(tactic: str | None) -> int:
    base = (tactic or "").split("/")[0].strip()
    return TACTICS.index(base) if base in TACTICS else len(TACTICS)


class _UF:
    def __init__(self, n: int):
        self.p = list(range(n))

    def find(self, x: int) -> int:
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a: int, b: int) -> None:
        self.p[self.find(a)] = self.find(b)


def build_chains(findings: list[dict], ctx: DetectionContext | None) -> list[dict]:
    """findings: dicts with entities (dict), evidence_event_ids, first_time, host, tactic etc."""
    findings = [{**f, "tactic": f.get("tactic") or f.get("attack_tactic"), "technique": f.get("technique") or f.get("attack_technique")} for f in findings]
    n = len(findings)
    uf = _UF(n)
    keys: list[set[str]] = []
    for f in findings:
        ent = f["entities"]
        host = f.get("host")
        ks: set[str] = set()
        pids = []
        if ent.get("pid") is not None:
            pids.append(ent["pid"])
        if ent.get("parent_pid") is not None:
            pids.append(ent["parent_pid"])
        for pid in pids:
            lineage = ctx.ancestors(str(host), pid) if ctx else [pid]
            for p in lineage:
                proc = ctx.proc_by_key.get((str(host), p)) if ctx else None
                pname = (proc or {}).get("process_name", "") or ""
                if pname.lower() in SYSTEM_PROCS:
                    continue
                ks.add(f"pid|{host}|{p}")
        for field in ("dst_ip", "task_name", "dropped_file", "registry_key", "service_name"):
            if ent.get(field):
                ks.add(f"{field}|{str(ent[field]).lower()}")
        for key in ("target", "process_path"):
            val = (ent.get(key) or "").lower()
            if val and any(w in val for w in ("\\temp\\", "\\appdata\\", "\\downloads\\", "\\programdata\\")):
                ks.add(f"path|{val}")
        keys.append(ks)
    owner: dict[str, int] = {}
    for i, ks in enumerate(keys):
        for k in ks:
            if k in owner:
                uf.union(i, owner[k])
            else:
                owner[k] = i
    groups: dict[int, list[int]] = defaultdict(list)
    for i in range(n):
        groups[uf.find(i)].append(i)
    chains: list[dict[str, Any]] = []
    for members in groups.values():
        items = sorted((findings[i] for i in members), key=lambda f: (f.get("first_time") or "9999", tactic_rank(f.get("tactic")), f["id"]))
        host = items[0].get("host")
        users = sorted({(f["entities"].get("user") or "") for f in items if f["entities"].get("user")})
        nodes = []
        for ordn, f in enumerate(items, 1):
            nodes.append({
                "ord": ordn, "time": f.get("first_time"), "type": "finding", "title": f["title"], "tactic": f.get("tactic"),
                "technique": f.get("technique"), "host": f.get("host"), "finding_id": f["id"], "severity": f["severity"],
                "confidence": f["confidence"], "evidence_event_ids": f["evidence_event_ids"],
                "description": f"[{f.get('tactic')} / {f.get('technique')}] {f['title']} at {f.get('first_time')}. {f.get('explanation') or ''}".strip(),
            })
        chains.append({"host": host, "users": users, "start": items[0].get("first_time"), "end": max((f.get("last_time") or "") for f in items) or None,
                       "stages": sorted({n_["tactic"] for n_ in nodes if n_["tactic"]}, key=tactic_rank), "nodes": nodes})
    chains.sort(key=lambda c: (-len(c["nodes"]), c["start"] or ""))
    for i, c in enumerate(chains, 1):
        c["chain_id"] = f"chain-{i}"
    return chains


def persist_chains(case_id: str, chains: list[dict]) -> None:
    db.run("DELETE FROM timeline_nodes WHERE case_id=?", (case_id,))
    rows = []
    for c in chains:
        for nd in c["nodes"]:
            rows.append((case_id, c["chain_id"], nd["ord"], nd["time"], nd["type"], nd["title"], nd["description"], nd["tactic"],
                         nd["technique"], nd["host"], nd["finding_id"], dumps(nd["evidence_event_ids"])))
    if rows:
        db.many("INSERT INTO timeline_nodes (case_id, chain_id, ord, time, type, title, description, tactic, technique, host, finding_id, evidence_event_ids) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", rows)


def load_chains(case_id: str) -> list[dict]:
    nodes = db.rows("SELECT * FROM timeline_nodes WHERE case_id=? ORDER BY chain_id, ord", (case_id,))
    chains: dict[str, dict] = {}
    for n in nodes:
        n["evidence_event_ids"] = loads(n["evidence_event_ids"], [])
        f = db.row("SELECT severity, confidence, analyst_status FROM findings WHERE id=?", (n["finding_id"],)) if n["finding_id"] else None
        n.update(f or {})
        chains.setdefault(n["chain_id"], {"chain_id": n["chain_id"], "host": n["host"], "nodes": []})["nodes"].append(n)
    out = []
    for c in chains.values():
        c["start"] = c["nodes"][0]["time"]
        c["stages"] = sorted({x["tactic"] for x in c["nodes"] if x["tactic"]}, key=tactic_rank)
        out.append(c)
    out.sort(key=lambda c: (-len(c["nodes"]), c["start"] or ""))
    return out
