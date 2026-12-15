"""Credential access and lateral movement rules."""
from __future__ import annotations

import re
from collections import defaultdict

from ..base import DetectionContext, FindingCandidate, Rule, fmt_cmd, lc, register
from ..rules.execution_persistence import PSEXEC_SERVICE_RE

LSASS_DUMP_RE = re.compile(r"procdump.*lsass|comsvcs(?:\.dll)?.*minidump|minidump.*lsass|sekurlsa|mimikatz|ntdsutil.*ifm|lsass\.dmp", re.I)
REG_SAVE_RE = re.compile(r"reg(?:\.exe)?\s+save\s+hklm\\(sam|security|system)\b", re.I)


@register
class CredentialAccess(Rule):
    """LSASS access / credential dumping.

    Fires on Sysmon 10 process access to lsass.exe with a credential-theft access mask by a non-allow-listed
    source, on known dump command lines (procdump, comsvcs MiniDump, mimikatz), and on `reg save` of SAM/SECURITY.
    Known false positives: EDR/AV agents and backup software that read LSASS (extend `lsass_allowed_sources`).
    """
    id = "R004"
    name = "LSASS access or credential dumping"
    description = "Process access to LSASS or command lines associated with credential dumping."
    tactic = "Credential Access"
    technique = "T1003.001"
    technique_name = "OS Credential Dumping: LSASS Memory"
    severity = "critical"

    def run(self, ctx: DetectionContext) -> list[FindingCandidate]:
        out = []
        cfg = ctx.cfg
        for e in ctx.events:
            t = e.get("event_type")
            if t == "process_access" and lc(e.get("target_image")).endswith("lsass.exe"):
                mask = lc(e["extra"].get("granted_access"))
                src = lc(e.get("process_name"))
                if src in cfg.lsass_allowed_sources or mask not in cfg.lsass_access_masks:
                    continue
                out.append(self.make(
                    [e], title=f"{e.get('process_name')} accessed LSASS memory on {e.get('host')}",
                    explanation=(f"{e.get('process_path') or e.get('process_name')} (PID {e.get('process_id')}) opened lsass.exe with "
                                 f"access mask {mask}, which allows reading credential material."),
                    key=f"lsass|{lc(e.get('process_path'))}|{e.get('process_id')}", confidence="high", score=0.9,
                    entities={"process_path": e.get("process_path"), "pid": e.get("process_id"), "granted_access": mask},
                ))
            elif t == "process_create":
                cmd = e.get("command_line") or ""
                if LSASS_DUMP_RE.search(cmd):
                    out.append(self.make([e], title=f"Credential dumping command on {e.get('host')}",
                                         explanation=f"Command line matches a credential-dumping pattern: {fmt_cmd(cmd)}",
                                         key=f"dump|{e['id']}", confidence="high", score=0.85,
                                         entities={"pid": e.get("process_id"), "process_path": e.get("process_path"), "command_line": fmt_cmd(cmd)}))
                elif REG_SAVE_RE.search(cmd):
                    hive = REG_SAVE_RE.search(cmd).group(1).upper()  # type: ignore[union-attr]
                    out.append(self.make([e], title=f"Registry hive {hive} exported on {e.get('host')}",
                                         explanation=f"reg save of the {hive} hive can be used to extract local credentials offline: {fmt_cmd(cmd)}",
                                         key=f"regsave|{e['id']}", confidence="medium", score=0.7, technique="T1003.002",
                                         technique_name="OS Credential Dumping: Security Account Manager",
                                         entities={"pid": e.get("process_id"), "process_path": e.get("process_path"), "command_line": fmt_cmd(cmd)}))
        return out


@register
class LateralMovement(Rule):
    """Lateral movement: remote service creation (PsExec-like), WMI/WinRM child processes, network-logon bursts.

    Known false positives: legitimate admin tooling (SCCM, Ansible/WinRM, backup agents, monitoring) and
    file servers that naturally see bursts of type-3 logons.
    """
    id = "R005"
    name = "Lateral movement (remote service, WMI, WinRM, SMB logons)"
    description = "Remote execution and authentication patterns that move an attacker between hosts."
    tactic = "Lateral Movement"
    technique = "T1021"
    technique_name = "Remote Services"
    severity = "high"
    SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe"}

    def run(self, ctx: DetectionContext) -> list[FindingCandidate]:
        out = []
        for e in ctx.events:
            t = e.get("event_type")
            if t == "service_install":
                svc, path = e["extra"].get("service_name") or "", e["extra"].get("service_path") or ""
                if PSEXEC_SERVICE_RE.search(svc) or PSEXEC_SERVICE_RE.search(path) or re.search(r"admin\$|\\\\[^\\]+\\", path, re.I):
                    out.append(self.make([e], title=f"Remote service '{svc}' installed on {e.get('host')}",
                                         explanation=f"Service '{svc}' ({fmt_cmd(path, 160)}) was installed in a way typical of PsExec-style remote execution.",
                                         key=f"svc|{lc(svc)}", confidence="high", score=0.85, technique="T1569.002",
                                         technique_name="System Services: Service Execution", entities={"service_name": svc, "service_path": path}))
            elif t == "process_create":
                parent, child = lc(e.get("parent_process_name")), lc(e.get("process_name"))
                cmd = e.get("command_line") or ""
                if parent == "wmiprvse.exe" and child in self.SHELLS:
                    out.append(self.make([e], title=f"WMI spawned {e.get('process_name')} on {e.get('host')}",
                                         explanation=f"wmiprvse.exe launched {e.get('process_name')} (PID {e.get('process_id')}): {fmt_cmd(cmd)}",
                                         key=f"wmi|{e['id']}", confidence="high", score=0.8, technique="T1047",
                                         technique_name="Windows Management Instrumentation",
                                         entities={"pid": e.get("process_id"), "process_path": e.get("process_path"), "parent_pid": e.get("parent_process_id"),
                                                   "command_line": fmt_cmd(cmd)}))
                elif parent in ("wsmprovhost.exe", "winrshost.exe") and child in self.SHELLS:
                    out.append(self.make([e], title=f"WinRM spawned {e.get('process_name')} on {e.get('host')}",
                                         explanation=f"{e.get('parent_process_name')} launched {e.get('process_name')}: {fmt_cmd(cmd)}",
                                         key=f"winrm|{e['id']}", confidence="high", score=0.8, technique="T1021.006",
                                         technique_name="Remote Services: Windows Remote Management",
                                         entities={"pid": e.get("process_id"), "process_path": e.get("process_path"), "command_line": fmt_cmd(cmd)}))
                elif re.search(r"\bpsexec(?:64)?(?:\.exe)?\b.*\\\\|wmic\s+/node:|invoke-command\s+.*-computername", lc(cmd)):
                    out.append(self.make([e], title=f"Remote execution command on {e.get('host')}",
                                         explanation=f"Command line performs remote execution: {fmt_cmd(cmd)}",
                                         key=f"remote|{e['id']}", confidence="medium", score=0.7,
                                         entities={"pid": e.get("process_id"), "process_path": e.get("process_path"), "command_line": fmt_cmd(cmd)}))
        # network logon bursts: many type-3 logons from one source within a window
        cfg = ctx.cfg
        by_src: dict[tuple, list[dict]] = defaultdict(list)
        for e in ctx.of_type("logon"):
            if e["extra"].get("logon_type") == 3 and e.get("src_ip") and e.get("_t") is not None:
                by_src[(e.get("host"), e["src_ip"])].append(e)
        for (host, src), evs in by_src.items():
            evs.sort(key=lambda x: x["_t"])
            lo = 0
            best: list[dict] = []
            for hi in range(len(evs)):
                while evs[hi]["_t"] - evs[lo]["_t"] > cfg.logon_burst_window_seconds:
                    lo += 1
                if hi - lo + 1 > len(best):
                    best = evs[lo : hi + 1]
            if len(best) >= cfg.logon_burst_count:
                users = sorted({str(b["user"]) for b in best if b.get("user")})
                out.append(self.make(best, title=f"Burst of network logons to {host} from {src}",
                                     explanation=(f"{len(best)} network (type 3) logons to {host} from {src} within "
                                                  f"{cfg.logon_burst_window_seconds}s using accounts: {', '.join(users[:5])}."),
                                     key=f"logons|{src}", confidence="medium", score=0.6, technique="T1021.002",
                                     technique_name="Remote Services: SMB/Windows Admin Shares", entities={"src_ip": src, "users": users[:10]}))
        return out
