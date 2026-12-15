"""Defense evasion (log clearing/time tampering) and initial-access rules."""
from __future__ import annotations

import re
from collections import defaultdict

from ..base import BROWSERS, DetectionContext, FindingCandidate, Rule, fmt_cmd, in_user_writable, lc, register
from ...util import basename

WEVTUTIL_CLEAR_RE = re.compile(r"wevtutil(?:\.exe)?\s+(?:cl|clear-log)\b|clear-eventlog|remove-eventlog", re.I)
ARCHIVE_OR_EXEC_EXT = (".zip", ".iso", ".exe", ".scr", ".js", ".jse", ".vbs", ".vbe", ".hta", ".lnk", ".bat", ".cmd", ".ps1", ".docm", ".xlsm", ".img", ".rar", ".7z")
OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe"}
MAIL_OR_BROWSER = BROWSERS | OFFICE | {"thunderbird.exe"}
SCRIPT_CHILDREN = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe"}


@register
class DefenseImpairment(Rule):
    """Security log cleared, suspicious time changes, and timestamp regressions inside a source file.

    Known false positives: log rotation by admins, NTP step corrections by unexpected processes, and files
    produced by merging several sources (use the per-file regression threshold). Reverse-sorted exports are ignored.
    """
    id = "R008"
    name = "Log clearing or timestamp tampering"
    description = "Event logs cleared, system time changed, or timestamps going backwards within a log source."
    tactic = "Defense Evasion"
    technique = "T1070.001"
    technique_name = "Indicator Removal: Clear Windows Event Logs"
    severity = "high"

    def run(self, ctx: DetectionContext) -> list[FindingCandidate]:
        out = []
        for e in ctx.events:
            t = e.get("event_type")
            if t == "log_cleared":
                out.append(self.make([e], title=f"Event log cleared on {e.get('host')}",
                                     explanation=f"Event {e.get('event_code')} records that an event log was cleared by {e.get('user') or 'an unknown account'}.",
                                     key=f"cleared|{e['id']}", confidence="high", score=0.9, entities={"actor": e.get("user")}))
            elif t == "process_create" and WEVTUTIL_CLEAR_RE.search(e.get("command_line") or ""):
                out.append(self.make([e], title=f"Log-clearing command on {e.get('host')}",
                                     explanation=f"Command line clears Windows event logs: {fmt_cmd(e.get('command_line'))}",
                                     key=f"wevtutil|{e['id']}", confidence="high", score=0.85,
                                     entities={"pid": e.get("process_id"), "process_path": e.get("process_path"), "command_line": fmt_cmd(e.get("command_line"))}))
            elif t == "time_change" and lc(e.get("process_name")) not in ("svchost.exe", "vmtoolsd.exe", "w32tm.exe"):
                out.append(self.make([e], title=f"System time changed by {e.get('process_name') or 'unknown'} on {e.get('host')}",
                                     explanation=f"System time was changed from {e['extra'].get('previous_time')} to {e['extra'].get('new_time')} by {e.get('process_path') or 'an unknown process'}.",
                                     key=f"time|{e['id']}", confidence="medium", score=0.6, technique="T1070.006",
                                     technique_name="Indicator Removal: Timestomp", entities={"process_path": e.get("process_path")}))
        # timestamp regressions within one evidence file (in record order)
        by_file: dict[tuple, list[dict]] = defaultdict(list)
        for e in ctx.events:
            if e.get("_t") is not None:
                by_file[(e.get("evidence_file_id"), e.get("host"))].append(e)
        for (fid, host), evs in by_file.items():
            if len(evs) < 20:
                continue
            evs.sort(key=lambda x: x["id"])  # id order == record order within the file
            drops = [(a, b) for a, b in zip(evs, evs[1:]) if a["_t"] - b["_t"] > ctx.cfg.time_regression_seconds]
            if not drops or len(drops) > 0.5 * (len(evs) - 1):  # reverse-sorted exports regress constantly
                continue
            a, b = drops[0]
            out.append(self.make([a, b], title=f"Timestamps go backwards in a log source for {host}",
                                 explanation=(f"{len(drops)} record(s) in one source file for {host} are older than the preceding record by more than "
                                              f"{ctx.cfg.time_regression_seconds}s (first: {a['timestamp']} followed by {b['timestamp']}), which can indicate tampering or a merged source."),
                                 key=f"regress|{fid}", severity="medium", confidence="low", score=0.35, technique="T1070.006",
                                 technique_name="Indicator Removal: Timestomp"))
        return out


@register
class InitialAccess(Rule):
    """Phishing-style initial access: browser/mail client drops an archive or executable, which is then executed;
    or an Office application spawns a script interpreter.

    Matching: a file with a risky extension is written to a user-writable path by a browser/mail/Office process,
    then within `initial_access_window_seconds` a process whose image path contains that file's name stem
    (e.g. extracted from the archive) runs from a user-writable directory.
    Known false positives: users downloading and running legitimate installers from Downloads; Office add-ins and
    macros used by the business that spawn cmd/powershell.
    """
    id = "R009"
    name = "Initial access: downloaded file executed"
    description = "A download from a browser or mail client is subsequently executed (or Office spawns a shell)."
    tactic = "Initial Access"
    technique = "T1204.002"
    technique_name = "User Execution: Malicious File"
    severity = "high"

    def run(self, ctx: DetectionContext) -> list[FindingCandidate]:
        cfg = ctx.cfg
        drops = [e for e in ctx.of_type("file_create")
                 if lc(e.get("process_name")) in MAIL_OR_BROWSER and lc(e.get("file_path")).endswith(ARCHIVE_OR_EXEC_EXT)
                 and in_user_writable(e.get("file_path")) and e.get("_t") is not None]
        procs = [e for e in ctx.of_type("process_create") if e.get("_t") is not None and in_user_writable(e.get("process_path"))]
        out = []
        used: set[str] = set()
        for d in drops:
            base = basename(d["file_path"]) or ""
            stem = base.rsplit(".", 1)[0].lower()
            if len(stem) < 3:
                continue
            for p in procs:
                if p.get("host") != d.get("host"):
                    continue
                dt = p["_t"] - d["_t"]
                if not 0 <= dt <= cfg.initial_access_window_seconds:
                    continue
                path = lc(p.get("process_path"))
                if stem in path and lc(basename(p["process_path"])) != lc(base) or path == lc(d["file_path"]):
                    key = f"drop|{lc(d['file_path'])}|{lc(p['process_path'])}"
                    if key in used:
                        continue
                    used.add(key)
                    chain = [d, p]
                    # include the extraction step (file written by explorer/7zip between drop and run)
                    chain += [x for x in ctx.of_type("file_create") if x.get("host") == d.get("host") and x.get("_t") is not None
                              and d["_t"] <= x["_t"] <= p["_t"] and stem in lc(x.get("file_path")) and x["id"] != d["id"]]
                    out.append(self.make(
                        chain, title=f"Downloaded file '{base}' was executed on {d.get('host')}",
                        explanation=(f"{d.get('process_name')} wrote {d['file_path']} and {int(dt)}s later {p.get('process_path')} "
                                     f"(PID {p.get('process_id')}, parent {p.get('parent_process_name')}) ran from a user-writable location."),
                        key=key, confidence="high", score=0.8,
                        entities={"dropped_file": d["file_path"], "process_path": p.get("process_path"), "pid": p.get("process_id"),
                                  "parent": p.get("parent_process_name"), "downloaded_by": d.get("process_name")},
                        technique="T1204.002", technique_name="User Execution: Malicious File",
                    ))
        for e in ctx.of_type("process_create"):
            if lc(e.get("parent_process_name")) in OFFICE and lc(e.get("process_name")) in SCRIPT_CHILDREN:
                out.append(self.make(
                    [e], title=f"{e.get('parent_process_name')} spawned {e.get('process_name')} on {e.get('host')}",
                    explanation=f"{e.get('parent_process_name')} launched {e.get('process_name')}: {fmt_cmd(e.get('command_line'))}. Office applications rarely start script interpreters during normal use.",
                    key=f"office|{e['id']}", confidence="medium", score=0.65, technique="T1566.001",
                    technique_name="Phishing: Spearphishing Attachment",
                    entities={"pid": e.get("process_id"), "process_path": e.get("process_path"), "parent": e.get("parent_process_name")}))
        return out
