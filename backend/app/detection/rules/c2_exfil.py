"""Command-and-control beaconing and collection/exfiltration rules."""
from __future__ import annotations

import re
import statistics
from collections import defaultdict

from ..base import BROWSERS, DetectionContext, FindingCandidate, Rule, fmt_cmd, is_external_ip, lc, register

ARCHIVE_EXT = (".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".cab")
ARCHIVE_PATH_RE = re.compile(r"([A-Za-z]:\\[^\s\"']+\.(?:zip|7z|rar|tar|gz|tgz))", re.I)
ARCHIVE_CMD_RE = re.compile(r"\b(?:7z|7za|7zr|rar|winrar)(?:\.exe)?\s+a\b|compress-archive|\btar(?:\.exe)?\s+-?[a-z]*c[a-z]*f", re.I)


@register
class Beaconing(Rule):
    """Beaconing: repeated outbound connections from one process to one external endpoint at regular intervals.

    Requires `beacon_min_count` connections and an interval jitter (stdev/mean) under `beacon_max_jitter`.
    Known false positives: update checkers, telemetry agents, NTP/heartbeat, cloud-sync clients, monitoring probes.
    """
    id = "R006"
    name = "Beacon-like external connections"
    description = "Regular-interval outbound connections to the same external destination."
    tactic = "Command and Control"
    technique = "T1071.001"
    technique_name = "Application Layer Protocol: Web Protocols"
    severity = "high"

    def run(self, ctx: DetectionContext) -> list[FindingCandidate]:
        cfg = ctx.cfg
        groups: dict[tuple, list[dict]] = defaultdict(list)
        for e in ctx.of_type("network_connect"):
            if is_external_ip(e.get("dst_ip"), cfg) and e.get("_t") is not None:
                groups[(e.get("host"), lc(e.get("process_name")), e["dst_ip"], e.get("dst_port"))].append(e)
        out = []
        for (host, proc, ip, port), evs in groups.items():
            if len(evs) < cfg.beacon_min_count:
                continue
            evs.sort(key=lambda x: x["_t"])
            gaps = [b["_t"] - a["_t"] for a, b in zip(evs, evs[1:])]
            mean = statistics.fmean(gaps)
            if mean < cfg.beacon_min_interval or mean > cfg.beacon_max_interval:
                continue
            jitter = (statistics.pstdev(gaps) / mean) if mean else 1.0
            if jitter > cfg.beacon_max_jitter:
                continue
            domains = {str(e["domain"]) for e in evs if e.get("domain")}
            out.append(self.make(
                evs, title=f"Beaconing from {evs[0].get('process_name')} to {ip}:{port}",
                explanation=(f"{evs[0].get('process_name')} on {host} made {len(evs)} connections to {ip}:{port} with a mean interval of "
                             f"{mean:.1f}s and {jitter * 100:.0f}% jitter, which is more regular than human-driven traffic."),
                key=f"beacon|{proc}|{ip}|{port}", confidence="high" if jitter < 0.15 else "medium", score=round(1 - jitter, 2),
                entities={"dst_ip": ip, "dst_port": port, "domains": sorted(domains)[:5], "process_path": evs[0].get("process_path"),
                          "pid": evs[0].get("process_id"), "mean_interval_s": round(mean, 1), "jitter": round(jitter, 3), "connections": len(evs)},
            ))
        return out


@register
class Exfiltration(Rule):
    """Archive creation followed by outbound transfer from the same host within `exfil_window_seconds`.

    Archives written by browsers/mail clients are treated as downloads and ignored.
    Known false positives: legitimate backups, developers zipping build artifacts then uploading to a service.
    """
    id = "R007"
    name = "Large archive followed by outbound transfer"
    description = "Data staged into an archive and then sent to an external endpoint."
    tactic = "Exfiltration"
    technique = "T1560.001, T1041"
    technique_name = "Archive Collected Data / Exfiltration Over C2 Channel"
    severity = "high"

    def run(self, ctx: DetectionContext) -> list[FindingCandidate]:
        cfg = ctx.cfg
        archives: dict[tuple, list[dict]] = defaultdict(list)
        for e in ctx.events:
            if e.get("_t") is None:
                continue
            if e.get("event_type") == "file_create" and lc(e.get("file_path")).endswith(ARCHIVE_EXT) and lc(e.get("process_name")) not in BROWSERS | {"outlook.exe", "teams.exe"}:
                archives[(e.get("host"), lc(e["file_path"]))].append(e)
            elif e.get("event_type") == "process_create" and ARCHIVE_CMD_RE.search(e.get("command_line") or ""):
                m = ARCHIVE_PATH_RE.search(e["command_line"])
                archives[(e.get("host"), lc(m.group(1)) if m else "cmd:" + lc(e["command_line"]))].append(e)
        conns_by_host: dict[str, list[dict]] = defaultdict(list)
        for e in ctx.of_type("network_connect"):
            if is_external_ip(e.get("dst_ip"), cfg) and e.get("_t") is not None:
                conns_by_host[str(e.get("host"))].append(e)
        out = []
        for (host, key), evs in archives.items():
            t0 = min(e["_t"] for e in evs)
            after = [c for c in conns_by_host.get(str(host), []) if 0 <= c["_t"] - t0 <= cfg.exfil_window_seconds]
            if not after:
                continue
            after.sort(key=lambda c: c["_t"])
            dsts = sorted({f"{c['dst_ip']}:{c.get('dst_port')}" for c in after})
            out.append(self.make(
                evs + after[:5], title=f"Archive staged then sent externally from {host}",
                explanation=(f"An archive ({key if not key.startswith('cmd:') else 'created by command line'}) was created on {host} and "
                             f"{len(after)} outbound connection(s) to {', '.join(dsts[:3])} followed within {cfg.exfil_window_seconds}s."),
                key=f"exfil|{key}", confidence="medium", score=0.65,
                entities={"archive": None if key.startswith("cmd:") else key, "destinations": dsts[:5], "process_path": evs[0].get("process_path"), "pid": evs[0].get("process_id")},
            ))
        return out
