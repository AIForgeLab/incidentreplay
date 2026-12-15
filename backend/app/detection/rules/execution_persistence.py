"""Execution, persistence and privilege-escalation rules."""
from __future__ import annotations

import base64
import re

from ..base import DetectionContext, FindingCandidate, Rule, fmt_cmd, in_user_writable, lc, register

PS_NAMES = {"powershell.exe", "pwsh.exe", "powershell_ise.exe"}
ENC_RE = re.compile(r"(?:^|\s)[-/](?:e|ec|enc|encodedcommand)\s+(['\"]?)([A-Za-z0-9+/=]{16,})\1", re.I)
STRONG = {
    "hidden window": re.compile(r"[-/](?:w|windowstyle)\s+h(?:idden)?\b", re.I),
    "execution-policy bypass": re.compile(r"[-/](?:ep|executionpolicy)\s+bypass", re.I),
    "Invoke-Expression": re.compile(r"\biex\b|invoke-expression", re.I),
    "download cradle": re.compile(r"downloadstring|downloadfile|invoke-webrequest|\biwr\b|net\.webclient|start-bitstransfer", re.I),
    "FromBase64String": re.compile(r"frombase64string", re.I),
}
WEAK = {"no profile": re.compile(r"[-/]no?p(?:rofile)?\b", re.I), "non-interactive": re.compile(r"[-/]noni", re.I)}


def decode_ps_base64(b64: str) -> str | None:
    """Statically decode a -EncodedCommand argument (UTF-16LE). Never executed."""
    try:
        raw = base64.b64decode(b64 + "=" * (-len(b64) % 4), validate=False)
    except Exception:
        return None
    for enc in ("utf-16-le", "utf-8"):
        text = raw.decode(enc, errors="replace")
        printable = sum((ch.isprintable() and ch != "�") or ch in "\r\n\t" for ch in text)  # U+FFFD = undecodable byte
        if text and printable / len(text) >= 0.85:
            return text
    return None


@register
class EncodedPowerShell(Rule):
    """Suspicious or encoded PowerShell.

    Fires when a PowerShell command line has an -EncodedCommand argument, or at least two strong
    indicators (hidden window, ExecutionPolicy bypass, IEX, download cradle, FromBase64String).
    Known false positives: legitimate admin scripts that use -ExecutionPolicy Bypass plus -WindowStyle
    Hidden (software deployment tools, RMM agents); management tooling that passes encoded commands.
    """
    id = "R001"
    name = "Suspicious or encoded PowerShell execution"
    description = "PowerShell launched with encoded commands or multiple evasion/download indicators."
    tactic = "Execution"
    technique = "T1059.001"
    technique_name = "Command and Scripting Interpreter: PowerShell"
    severity = "high"

    def run(self, ctx: DetectionContext) -> list[FindingCandidate]:
        out = []
        for e in ctx.of_type("process_create"):
            cmd = e.get("command_line") or ""
            if e.get("process_name", "") and lc(e["process_name"]) not in PS_NAMES and "powershell" not in lc(cmd) and "pwsh" not in lc(cmd):
                continue
            if not cmd:
                continue
            enc = ENC_RE.search(cmd)
            if enc and len(enc.group(2)) < ctx.cfg.min_base64_length:
                enc = None
            strong = [n for n, rx in STRONG.items() if rx.search(cmd)]
            weak = [n for n, rx in WEAK.items() if rx.search(cmd)]
            if not enc and len(strong) < 2:
                continue
            indicators = (["encoded command"] if enc else []) + strong + weak
            notes = []
            if enc:
                decoded = decode_ps_base64(enc.group(2))
                if decoded:
                    notes.append("Decoded -EncodedCommand (static decode, never executed): " + fmt_cmd(decoded.strip(), 400))
            high = bool(enc)
            out.append(self.make(
                [e], title=f"Suspicious PowerShell on {e.get('host')}" + (" (encoded command)" if enc else ""),
                explanation=(f"{e.get('process_name') or 'powershell'} (PID {e.get('process_id')}) was started by "
                             f"{e.get('parent_process_name') or 'an unknown parent'} with indicators: {', '.join(indicators)}."),
                key=f"ps|{e.get('process_id')}|{e.get('timestamp')}", confidence="high" if high else "medium", score=0.9 if high else 0.6,
                entities={"process_path": e.get("process_path"), "pid": e.get("process_id"), "parent": e.get("parent_process_name"),
                          "command_line": fmt_cmd(cmd)},
                notes=notes,
            ))
        return out


TASK_NAME_RE = re.compile(r"/tn\s+(?:\"([^\"]+)\"|'([^']+)'|(\S+))", re.I)
TASK_RUN_RE = re.compile(r"/tr\s+(?:\"([^\"]+)\"|'([^']+)'|(\S+))", re.I)
RUN_KEY_RE = re.compile(r"\\currentversion\\(run|runonce|runservices|runonceex)(\\|$)", re.I)
PSEXEC_SERVICE_RE = re.compile(r"psexe(?:c|svc)|paexec|remcom|csexec", re.I)


def _grp(m: re.Match | None) -> str | None:
    return next((g for g in m.groups() if g), None) if m else None


@register
class Persistence(Rule):
    """Persistence via scheduled task, Run/RunOnce key or new service.

    Known false positives: software installers/updaters (browsers, Office, Zoom, Adobe) create tasks,
    Run keys and services. Higher confidence is given when the target binary is in a user-writable path.
    """
    id = "R002"
    name = "Persistence via scheduled task, Run key or service"
    description = "Scheduled task creation, autorun registry values or service installation."
    tactic = "Persistence"
    technique = "T1053.005"
    technique_name = "Scheduled Task/Job: Scheduled Task"
    severity = "medium"

    def run(self, ctx: DetectionContext) -> list[FindingCandidate]:
        groups: dict[str, dict] = {}

        def add(key: str, ev: dict, **info) -> None:
            g = groups.setdefault(key, {"events": [], **info})
            g["events"].append(ev)
            for k, v in info.items():
                g.setdefault(k, v)

        for e in ctx.events:
            host, cmd, t = e.get("host"), e.get("command_line") or "", e.get("event_type")
            if t == "process_create" and "schtasks" in lc(e.get("process_name")) + lc(cmd) and "/create" in lc(cmd):
                name = _grp(TASK_NAME_RE.search(cmd)) or "unnamed"
                add(f"task|{lc(name).lstrip(chr(92))}", e, kind="task", name=name, target=_grp(TASK_RUN_RE.search(cmd)))
            elif t == "scheduled_task":
                name = e["extra"].get("task_name") or "unnamed"
                add(f"task|{lc(name).lstrip(chr(92))}", e, kind="task", name=name.lstrip("\\"), target=e["extra"].get("task_command"))
            elif t == "registry_set" and e.get("registry_key") and RUN_KEY_RE.search(e["registry_key"]):
                add(f"run|{lc(e['registry_key'])}", e, kind="run", name=e["registry_key"], target=e["extra"].get("details"))
            elif t == "service_install":
                svc = e["extra"].get("service_name") or ""
                if PSEXEC_SERVICE_RE.search(svc) or PSEXEC_SERVICE_RE.search(e["extra"].get("service_path") or ""):
                    continue  # handled by the lateral-movement rule
                add(f"svc|{lc(svc)}", e, kind="service", name=svc, target=e["extra"].get("service_path"))
            elif t == "process_create" and re.search(r"\bsc(?:\.exe)?\s+(?:\\\\\S+\s+)?create\b", lc(cmd)):
                m = re.search(r"create\s+(\S+)", cmd, re.I)
                if not PSEXEC_SERVICE_RE.search(cmd):
                    add(f"svc|{lc(m.group(1) if m else cmd)}", e, kind="service", name=m.group(1) if m else "unknown", target=cmd)

        out = []
        for key, g in groups.items():
            kind, name, target = g["kind"], g["name"], g.get("target")
            writable = in_user_writable(target) or in_user_writable(" ".join(lc(x.get("command_line")) for x in g["events"]))
            tech = {"task": ("T1053.005", "Scheduled Task/Job: Scheduled Task"), "run": ("T1547.001", "Registry Run Keys / Startup Folder"),
                    "service": ("T1543.003", "Create or Modify System Process: Windows Service")}[kind]
            label = {"task": "scheduled task", "run": "autorun registry key", "service": "service"}[kind]
            out.append(self.make(
                g["events"], title=f"Persistence via {label} '{name}'",
                explanation=(f"A {label} '{name}' was created on {g['events'][0].get('host')}"
                             + (f" pointing at {fmt_cmd(target, 200)}" if target else "")
                             + (" (target is in a user-writable location)." if writable else ".")),
                key=key, confidence="high" if writable else "medium", score=0.85 if writable else 0.55,
                severity="high" if writable else "medium", technique=tech[0], technique_name=tech[1],
                entities={"task_name": name if kind == "task" else None, "registry_key": name if kind == "run" else None,
                          "service_name": name if kind == "service" else None, "target": target,
                          "pid": g["events"][0].get("process_id"), "process_path": g["events"][0].get("process_path"),
                          "parent_pid": g["events"][0].get("parent_process_id")},
            ))
        return out


@register
class LocalAdminAdded(Rule):
    """New local-administrator membership (Security 4732 on 'Administrators', or `net localgroup administrators /add`).

    Known false positives: help-desk provisioning, imaging/MDM enrolment, domain join automation.
    """
    id = "R003"
    name = "New local administrator membership"
    description = "A user was added to the local Administrators group."
    tactic = "Privilege Escalation"
    technique = "T1098"
    technique_name = "Account Manipulation"
    severity = "high"

    def run(self, ctx: DetectionContext) -> list[FindingCandidate]:
        out = []
        for e in ctx.events:
            member = actor = None
            if e.get("event_type") == "group_change" and lc(e["extra"].get("group_name")) in ("administrators", "administradores", "administrateurs"):
                member, actor = e["extra"].get("member"), e["extra"].get("actor") or e.get("user")
            elif e.get("event_type") == "process_create" and re.search(r"net1?(?:\.exe)?\s+localgroup\s+administrators\s+\S+\s+/add", lc(e.get("command_line")), re.I):
                m = re.search(r"administrators\s+(\S+)\s+/add", e["command_line"], re.I)
                member, actor = (m.group(1) if m else None), e.get("user")
            else:
                continue
            out.append(self.make(
                [e], title=f"User '{member or 'unknown'}' added to local Administrators on {e.get('host')}",
                explanation=f"{actor or 'An account'} added {member or 'a member'} to the local Administrators group on {e.get('host')}.",
                key=f"admin|{lc(member)}", confidence="high", score=0.8, entities={"member": member, "actor": actor},
            ))
        return out
