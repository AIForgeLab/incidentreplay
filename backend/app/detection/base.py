"""Rule framework. Adding a rule = one small class with @register. Rules are pure functions of events."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any

from ..parsers.common import ts_to_epoch

TACTICS = [
    "Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
    "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
    "Collection", "Command and Control", "Exfiltration", "Impact",
]
SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

BROWSERS = {"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "iexplore.exe", "opera.exe"}
USER_WRITABLE = ("\\appdata\\", "\\temp\\", "\\downloads\\", "\\programdata\\", "\\users\\public\\", "\\windows\\temp\\", "\\desktop\\")


@dataclass
class DetectionConfig:
    """Every threshold lives here (no magic numbers in rules)."""
    # Tightened after the first accuracy run: 5 connections at 30% jitter matched random benign noise by chance
    # (4 gaps is too small a sample for a loose jitter threshold). See docs/detection_accuracy.md.
    beacon_min_count: int = 6
    beacon_max_jitter: float = 0.25          # stdev/mean of inter-connection intervals
    beacon_min_interval: float = 1.0         # seconds
    beacon_max_interval: float = 1800.0
    treat_documentation_ips_as_external: bool = True  # lets 203.0.113.0/24 demo IPs count as external
    exfil_window_seconds: int = 900
    initial_access_window_seconds: int = 1800
    logon_burst_count: int = 10
    logon_burst_window_seconds: int = 60
    time_regression_seconds: int = 300
    min_base64_length: int = 16
    lsass_access_masks: tuple[str, ...] = ("0x1010", "0x1410", "0x1438", "0x143a", "0x1f0fff", "0x1f1fff", "0x1f2fff", "0x1f3fff", "0x1fffff")
    lsass_allowed_sources: tuple[str, ...] = ("csrss.exe", "wininit.exe", "services.exe", "lsm.exe", "msmpeng.exe", "svchost.exe", "wmiprvse.exe", "werfault.exe")


@dataclass
class FindingCandidate:
    rule_id: str
    title: str
    severity: str
    confidence: str                      # low | medium | high
    score: float
    evidence_event_ids: list[int]
    explanation: str
    entities: dict[str, Any]
    tactic: str
    technique: str
    technique_name: str
    host: str | None
    first_time: str | None
    last_time: str | None
    dedupe_key: str
    notes: list[str] = field(default_factory=list)


class DetectionContext:
    def __init__(self, events: list[dict], config: DetectionConfig | None = None):
        self.cfg = config or DetectionConfig()
        self.events = events
        for e in events:
            e["_t"] = ts_to_epoch(e.get("timestamp"))
            e.setdefault("extra", {})
        self.by_id = {e["id"]: e for e in events}
        self.proc_by_key: dict[tuple[str, int], dict] = {}
        for e in events:
            if e.get("event_type") == "process_create" and e.get("process_id") is not None:
                self.proc_by_key[(str(e.get("host")), e["process_id"])] = e

    def of_type(self, *types: str) -> list[dict]:
        return [e for e in self.events if e.get("event_type") in types]

    def ancestors(self, host: str, pid: int | None, depth: int = 12) -> list[int]:
        out: list[int] = []
        seen: set[int] = set()
        while pid is not None and depth > 0 and pid not in seen:
            out.append(pid)
            seen.add(pid)
            proc = self.proc_by_key.get((str(host), pid))
            pid = proc.get("parent_process_id") if proc else None
            depth -= 1
        return out


class Rule:
    id = ""
    name = ""
    description = ""
    tactic = ""
    technique = ""
    technique_name = ""
    severity = "medium"

    def run(self, ctx: DetectionContext) -> list[FindingCandidate]:  # pragma: no cover - interface
        raise NotImplementedError

    def make(self, events: list[dict], *, title: str, explanation: str, key: str, severity: str | None = None,
             confidence: str = "medium", score: float = 0.6, entities: dict | None = None, notes: list[str] | None = None,
             technique: str | None = None, technique_name: str | None = None, tactic: str | None = None) -> FindingCandidate:
        events = sorted(events, key=lambda e: (e.get("_t") is None, e.get("_t") or 0, e["id"]))
        times = [e["timestamp"] for e in events if e.get("timestamp")]
        first = events[0]
        ents = {"host": first.get("host"), "user": first.get("user")}
        ents.update(entities or {})
        return FindingCandidate(
            rule_id=self.id, title=title, severity=severity or self.severity, confidence=confidence, score=score,
            evidence_event_ids=[e["id"] for e in events], explanation=explanation, entities=ents,
            tactic=tactic or self.tactic, technique=technique or self.technique,
            technique_name=technique_name or self.technique_name, host=first.get("host"),
            first_time=times[0] if times else None, last_time=times[-1] if times else None,
            dedupe_key=f"{self.id}|{first.get('host')}|{key}".lower(), notes=notes or [],
        )


REGISTRY: dict[str, Rule] = {}


def register(cls: type[Rule]) -> type[Rule]:
    REGISTRY[cls.id] = cls()
    return cls


# ----------------------------------------------------------------------------- helpers
def lc(s: str | None) -> str:
    return (s or "").lower()


def is_external_ip(ip: str | None, cfg: DetectionConfig) -> bool:
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip.strip("[]"))
    except ValueError:
        return False
    if addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        return False
    documentation = any(addr in ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))
    if documentation:
        return cfg.treat_documentation_ips_as_external
    return not addr.is_private


def in_user_writable(path: str | None) -> bool:
    p = lc(path).replace("/", "\\")
    return any(x in p for x in USER_WRITABLE)


def fmt_cmd(cmd: str | None, n: int = 240) -> str:
    cmd = (cmd or "").strip()
    return cmd if len(cmd) <= n else cmd[: n - 1] + "…"


RE_FLAGS = re.I
