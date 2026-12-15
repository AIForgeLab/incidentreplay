"""Offline narrative engine: turns the deterministic case brief into an analyst-style attack story and answers
copilot questions, with no language model and no network.

How it works (all deterministic, so the same brief always gives the same text):
- a small knowledge base maps ATT&CK techniques/tactics to plain-English explanations, impact, containment,
  recommendations and open questions;
- findings are ordered by time and stitched into a chronology with relative timing;
- a pattern matcher names well-known intrusion shapes (always labelled as inference);
- the copilot scores the question against intents (keyword lists) and falls back to entity lookup.

Rules decide, this engine explains: every "fact" claim reuses text that detection rules produced from the cited
events, and anything else is an "inference" with a stated confidence. The verifier still checks every citation.
"""
from __future__ import annotations

import re
from datetime import datetime

# --------------------------------------------------------------------------- knowledge base
# technique prefix -> plain explanation, why it matters, containment, recommendation, open question
TECHNIQUES: dict[str, dict[str, str]] = {
    "T1204": {"action": "a downloaded file was opened and executed by the user",
              "why": "user execution of a downloaded file is the most common way commodity malware gets its first foothold",
              "contain": "Quarantine the downloaded file and any copies, and block its hash on endpoint protection.",
              "recommend": "Block execution from Downloads, Temp and archive-extraction folders with application control (AppLocker/WDAC).",
              "question": "Where did the downloaded file come from (email link, website, chat)?"},
    "T1566": {"action": "an Office or mail application spawned a suspicious child process",
              "why": "documents that launch scripts or executables are a classic phishing delivery technique",
              "contain": "Search mailboxes for the same attachment or link and purge it.",
              "recommend": "Enable Attack Surface Reduction rules that stop Office applications from creating child processes.",
              "question": "Did other users receive the same email or attachment?"},
    "T1059": {"action": "a script interpreter ran with suspicious options",
              "why": "attackers use PowerShell and other interpreters to run code in memory and download further tooling",
              "contain": "Capture the full command line and any decoded script content for forensics before cleaning the host.",
              "recommend": "Turn on PowerShell Script Block and Module logging, and constrain PowerShell for standard users.",
              "question": "Did the script download or launch any further payloads not covered by these logs?"},
    "T1053": {"action": "a scheduled task was created so the malware would run again later",
              "why": "a scheduled task lets the attacker survive reboots and logoffs",
              "contain": "Export, then delete the malicious scheduled task(s).",
              "recommend": "Alert on scheduled tasks that point at user-writable folders.",
              "question": "Do other hosts have a scheduled task with the same name or action?"},
    "T1547": {"action": "an autorun registry key was set so the malware starts at logon",
              "why": "Run keys give the attacker automatic re-entry every time the user signs in",
              "contain": "Export, then remove the malicious autorun registry values.",
              "recommend": "Monitor Run/RunOnce keys for new values pointing at user-writable paths.",
              "question": "Do other hosts have the same autorun value?"},
    "T1543": {"action": "a Windows service was created for persistence",
              "why": "a malicious service runs with SYSTEM privileges and survives reboots",
              "contain": "Stop and delete the malicious service after capturing its binary.",
              "recommend": "Alert on new services whose binary is outside Program Files or System32.",
              "question": "Was the service binary present on other hosts?"},
    "T1098": {"action": "an account was given extra privileges",
              "why": "added privileges let the attacker act as an administrator and disable defences",
              "contain": "Remove the unauthorised group membership and reset the affected account.",
              "recommend": "Alert on changes to privileged groups and review membership regularly.",
              "question": "Who authorised the group change, and was it ticketed?"},
    "T1136": {"action": "a new account was created",
              "why": "a rogue account gives the attacker a quiet way back in",
              "contain": "Disable the unauthorised account.",
              "recommend": "Alert on local account creation on workstations.",
              "question": "Was the new account used to sign in anywhere else?"},
    "T1003": {"action": "credential material was accessed (LSASS memory or registry hives)",
              "why": "stolen credentials let the attacker move to other systems as a legitimate user",
              "contain": "Reset passwords for every account that signed in to the affected host, starting with privileged accounts.",
              "recommend": "Enable LSA Protection (RunAsPPL) and Credential Guard, and remove local admin rights from standard users.",
              "question": "Which accounts had cached credentials on the host at the time?"},
    "T1569": {"action": "a remote service was installed to execute code",
              "why": "remote service execution (PsExec-style) is a common way to move laterally",
              "contain": "Block SMB/RPC between workstations and remove the remote service.",
              "recommend": "Restrict administrative shares and remote service creation to jump hosts.",
              "question": "Which host issued the remote service installation?"},
    "T1047": {"action": "WMI was used to launch a process",
              "why": "WMI lets attackers run commands on remote systems without dropping files",
              "contain": "Restrict remote WMI to administrative hosts.",
              "recommend": "Log WMI activity and alert on WmiPrvSE spawning shells.",
              "question": "Which host initiated the WMI execution?"},
    "T1021": {"action": "remote access protocols were used to reach another host",
              "why": "lateral movement spreads the incident beyond the first host",
              "contain": "Isolate the destination host(s) and block the source account from remote logons.",
              "recommend": "Segment workstations and limit remote management protocols to admin networks.",
              "question": "What did the attacker do on the destination host(s)?"},
    "T1071": {"action": "the host connected to an external server at a regular, beacon-like interval",
              "why": "regular callbacks are typical of malware checking in with a command-and-control server",
              "contain": "Block the external IP/domain at the firewall and proxy.",
              "recommend": "Alert on periodic outbound connections from non-browser processes.",
              "question": "Is any other host talking to the same external address?"},
    "T1560": {"action": "data was packed into an archive",
              "why": "archiving is the usual staging step before stealing data",
              "contain": "Preserve the archive (if still present) to determine exactly what was collected.",
              "recommend": "Alert on archive tools run against user or share folders followed by large uploads.",
              "question": "What files were inside the archive?"},
    "T1041": {"action": "data was sent out to an external destination",
              "why": "outbound transfer after staging indicates possible data theft",
              "contain": "Block the destination and assess which data left the network.",
              "recommend": "Deploy egress filtering and data-loss-prevention monitoring for large outbound transfers.",
              "question": "How much data was sent, and does it include personal or regulated data?"},
    "T1048": {"action": "data was sent out over an alternative protocol",
              "why": "outbound transfer after staging indicates possible data theft",
              "contain": "Block the destination and assess which data left the network.",
              "recommend": "Deploy egress filtering and data-loss-prevention monitoring for large outbound transfers.",
              "question": "How much data was sent, and does it include personal or regulated data?"},
    "T1070": {"action": "logs or timestamps were tampered with",
              "why": "clearing logs or changing time is an attempt to hide activity from investigators",
              "contain": "Collect logs from central storage (SIEM/forwarders) since local copies may be incomplete.",
              "recommend": "Forward security logs off-host in real time so local clearing cannot erase them.",
              "question": "What activity happened in the window where logs are missing?"},
    "T1562": {"action": "security tooling was disabled or weakened",
              "why": "disabling defences lets later stages run without being blocked",
              "contain": "Re-enable and verify endpoint protection on the affected host.",
              "recommend": "Enable tamper protection for endpoint security products.",
              "question": "Which other hosts show security tooling being disabled?"},
    "T1033": {"action": "the attacker enumerated the current user and privileges",
              "why": "discovery commands show the attacker orienting themselves before escalating",
              "contain": "Treat the host as hands-on-keyboard compromised.",
              "recommend": "Alert on bursts of discovery commands (whoami, net, nltest) from unusual parents.",
              "question": "What other discovery commands were run?"},
}
TACTIC_FALLBACK: dict[str, dict[str, str]] = {
    "Initial Access": TECHNIQUES["T1204"], "Execution": TECHNIQUES["T1059"], "Persistence": TECHNIQUES["T1053"],
    "Privilege Escalation": TECHNIQUES["T1098"], "Credential Access": TECHNIQUES["T1003"], "Lateral Movement": TECHNIQUES["T1021"],
    "Command and Control": TECHNIQUES["T1071"], "Collection": TECHNIQUES["T1560"], "Exfiltration": TECHNIQUES["T1041"],
    "Defense Evasion": TECHNIQUES["T1070"], "Discovery": TECHNIQUES["T1033"],
}
GENERIC = {"action": "suspicious activity was detected", "why": "it matched a detection rule",
           "contain": "Isolate the affected host after preserving volatile evidence.",
           "recommend": "Review the detection and tune it for this environment.", "question": "Is this activity expected in this environment?"}

# Named intrusion shapes: (required tactics, name, explanation)
PATTERNS: list[tuple[set[str], str, str]] = [
    ({"Credential Access", "Lateral Movement", "Defense Evasion"}, "a hands-on-keyboard intrusion with ransomware-precursor traits",
     "credential theft, lateral movement and log tampering together are frequently seen before ransomware deployment"),
    ({"Collection", "Exfiltration"}, "a data-theft operation", "data was staged into an archive and then sent to an external destination"),
    ({"Credential Access", "Lateral Movement"}, "a credential-driven lateral movement campaign",
     "stolen credentials appear to have been used to reach additional systems"),
    ({"Initial Access", "Execution", "Persistence"}, "a phishing-to-persistence intrusion",
     "a user-executed payload led to script execution and a persistence mechanism, a common commodity-malware sequence"),
    ({"Execution", "Command and Control"}, "a malware infection with an active command-and-control channel",
     "malicious code ran and then began calling out to external infrastructure"),
    ({"Lateral Movement"}, "lateral movement between hosts", "remote execution techniques were used against one or more hosts"),
]
KILL_CHAIN = ["Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence", "Privilege Escalation", "Defense Evasion",
              "Credential Access", "Discovery", "Lateral Movement", "Collection", "Command and Control", "Exfiltration", "Impact"]


def kb(f: dict) -> dict[str, str]:
    tech = (f.get("technique") or "").split(".")[0]
    return TECHNIQUES.get(tech) or TACTIC_FALLBACK.get(f.get("tactic") or "") or GENERIC


# --------------------------------------------------------------------------- helpers
def _ids(f: dict) -> list[int]:
    return [i for i in f.get("evidence_event_ids", []) if isinstance(i, int)]


def _parse(t: str | None) -> datetime | None:
    if not t:
        return None
    try:
        return datetime.fromisoformat(t.replace("Z", "+00:00"))
    except ValueError:
        return None


def _hms(t: str | None) -> str:
    d = _parse(t)
    return d.strftime("%H:%M:%S UTC") if d else "an unknown time"


def _day(t: str | None) -> str:
    d = _parse(t)
    return d.strftime("%d %b %Y") if d else "an unknown date"


def _gap(a: str | None, b: str | None) -> str | None:
    da, db_ = _parse(a), _parse(b)
    if not da or not db_:
        return None
    s = int((db_ - da).total_seconds())
    if s < 0:
        return None
    if s < 90:
        return f"{s} seconds"
    if s < 5400:
        return f"{round(s / 60)} minutes"
    if s < 172800:
        return f"{round(s / 3600, 1):g} hours"
    return f"{round(s / 86400, 1):g} days"


def _join(items: list[str]) -> str:
    items = [i for i in items if i]
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + " and " + items[-1]


def _uniq(items: list[str]) -> list[str]:
    return list(dict.fromkeys(i for i in items if i))


def _cap(s: str) -> str:
    return s[:1].upper() + s[1:] if s else s


def finding_time(f: dict, brief: dict) -> str:
    if f.get("first_time"):
        return f["first_time"]
    for c in brief.get("attack_chain", []):
        for s in c.get("stages", []):
            if s.get("title") == f.get("title") and s.get("time"):
                return s["time"]
    return ""


def ordered_findings(brief: dict) -> list[dict]:
    fs = list(brief.get("findings", []))
    return sorted(fs, key=lambda f: (finding_time(f, brief) or "9999", KILL_CHAIN.index(f["tactic"]) if f.get("tactic") in KILL_CHAIN else 99))


def entities(fs: list[dict], key: str) -> list[str]:
    return sorted({str(f.get("entities", {}).get(key)) for f in fs if f.get("entities", {}).get(key)})


def overall_severity(fs: list[dict]) -> str:
    order = ["info", "low", "medium", "high", "critical"]
    sev = max((order.index(f.get("severity", "info")) if f.get("severity") in order else 0 for f in fs), default=0)
    tactics = {f.get("tactic") for f in fs}
    if sev >= 3 and len(tactics & {"Credential Access", "Lateral Movement", "Exfiltration"}) >= 2:
        sev = 4
    return order[sev]


def match_pattern(fs: list[dict]) -> tuple[str, str] | None:
    tactics = {f.get("tactic") for f in fs}
    for need, name, why in PATTERNS:
        if need <= tactics:
            return name, why
    return None


def external_iocs(brief: dict, types: tuple[str, ...] = ("ip", "domain", "url")) -> list[str]:
    return [i["value"] for i in brief.get("iocs", []) if i.get("type") in types]


def _claim(text: str, kind: str, conf: str, ids: list[int]) -> dict:
    return {"text": text, "type": kind, "confidence": conf, "evidence_event_ids": ids}


# --------------------------------------------------------------------------- story
def compose_story(brief: dict) -> dict:
    fs = ordered_findings(brief)
    if not fs:
        return {
            "executive_summary": "No detection rule fired on the evidence in this case, so there is no reconstructed attack to describe. "
                                 "This does not prove the system is clean: the rules cover a defined set of techniques and the uploaded logs may be incomplete.",
            "attack_story": [], "root_cause_hypothesis": "Unknown: no suspicious activity was detected.",
            "scope_and_impact": "No affected hosts were identified by the detection rules.",
            "containment_steps": [], "recommendations": ["Confirm that the expected log sources (Sysmon, Security, PowerShell) were collected for the right time window."],
            "open_questions": ["Were the right hosts and time range collected?"],
        }
    hosts, users = entities(fs, "host"), entities(fs, "user")
    t0, t1 = finding_time(fs[0], brief), finding_time(fs[-1], brief)
    sev = overall_severity(fs)
    pattern = match_pattern(fs)
    iocs = external_iocs(brief)

    # --- stages
    stages = []
    prev_time: str | None = None
    for n, f in enumerate(fs, 1):
        k, ids, t = kb(f), _ids(f), finding_time(f, brief)
        conf = "high" if f.get("confidence") == "high" else "medium" if f.get("confidence") == "medium" else "low"
        gap = _gap(prev_time, t) if n > 1 else None
        when = f"At {_hms(t)}" + (f", {gap} after the previous step" if gap else "")
        narrative = f"{when}, {k['action']} ({f.get('technique')}, {f.get('tactic')}). {_cap(k['why'])}."
        claims = [_claim(f.get("why_it_fired") or f["title"], "fact", conf, ids)]
        for note in f.get("notes", []):
            claims.append(_claim(note, "fact", "high", ids))
        if f.get("analyst_status") == "confirmed":
            claims.append(_claim("An analyst has reviewed and confirmed this finding.", "fact", "high", ids))
        claims.append(_claim(f"Interpretation: {k['why']}. This maps to MITRE ATT&CK {f.get('technique')} ({f.get('technique_name') or f.get('tactic')}); "
                             "detection rules are heuristics, so intent should be confirmed by the analyst.", "inference", "medium", ids))
        stages.append({"stage": f["title"], "tactic": f.get("tactic", ""), "narrative": narrative, "claims": claims})
        prev_time = t or prev_time

    # --- executive summary
    steps = _uniq([kb(f)["action"] for f in fs])
    span = _gap(t0, t1)
    summary = (f"On {_day(t0)}, between {_hms(t0)} and {_hms(t1)}" + (f" (about {span})" if span and t0 != t1 else "") +
               f", detection rules reconstructed {len(fs)} suspicious step(s) on {_join(hosts) or 'an unidentified host'}"
               + (f" involving the account(s) {_join(users)}" if users else "") + ". ")
    summary += f"In order: {_join(steps[:6])}" + (" and further activity" if len(steps) > 6 else "") + ". "
    if pattern:
        summary += f"Taken together this looks like {pattern[0]}: {pattern[1]} (inference, medium confidence). "
    if iocs:
        summary += f"External infrastructure involved: {_join(iocs[:3])}" + (f" and {len(iocs) - 3} more" if len(iocs) > 3 else "") + ". "
    summary += f"Overall severity is assessed as {sev.upper()}. "
    confirmed = sum(1 for f in fs if f.get("analyst_status") == "confirmed")
    summary += (f"{confirmed} of {len(fs)} findings have been confirmed by an analyst." if confirmed
                else "Findings are pending analyst review; validate the sequence against the raw events before sharing.")

    # --- root cause
    entry = next((f for f in fs if f.get("tactic") == "Initial Access"), None)
    if entry:
        root = (f"Hypothesis (inference, medium confidence): the intrusion most likely started when {kb(entry)['action']} at {_hms(finding_time(entry, brief))} "
                f"(\"{entry['title']}\"). The delivery channel (email, web, removable media) is not visible in these logs; confirm it with mail and proxy records.")
    else:
        root = (f"The entry vector is unknown: no initial-access rule fired. The earliest suspicious activity is \"{fs[0]['title']}\" at {_hms(t0)}, "
                "so the real starting point is at or before that time (inference, low confidence).")

    # --- scope
    tactics = _uniq([f.get("tactic", "") for f in fs])
    scope = (f"Evidence shows activity on {len(hosts) or 'an unknown number of'} host(s) ({_join(hosts) or 'unidentified'})"
             + (f" and {len(users)} account(s) ({_join(users)})" if users else "") + f", spanning the tactics {_join(tactics)}. ")
    if "Exfiltration" in tactics:
        scope += "Data appears to have left the network; the volume and content must be established before deciding on notification duties. "
    elif "Command and Control" in tactics:
        scope += "An external control channel was active, so data access beyond what the logs show cannot be ruled out. "
    if "Credential Access" in tactics:
        scope += "Credentials on the affected host should be treated as compromised. "
    if "Lateral Movement" not in tactics:
        scope += "No lateral movement was detected, but that only covers the hosts whose logs were uploaded."
    else:
        scope += "Lateral movement was detected, so additional hosts may be affected."

    # --- containment and recommendations
    contain = []
    if hosts:
        contain.append(f"Isolate {_join(hosts)} from the network after capturing memory and volatile evidence.")
    if iocs:
        contain.append(f"Block these indicators at the firewall, proxy and DNS: {_join(iocs[:5])}.")
    if users:
        contain.append(f"Disable or reset {_join(users)} and review their recent sign-ins.")
    contain += [kb(f)["contain"] for f in fs]
    recs = _uniq([kb(f)["recommend"] for f in fs] + ["Hunt for the same indicators and process patterns across the rest of the estate.",
                                                    "Run a lessons-learned review and update detection coverage for the techniques observed."])
    questions = _uniq([kb(f)["question"] for f in fs])
    if "Command and Control" in tactics and "Exfiltration" not in tactics:
        questions.append("Was any data sent over the command-and-control channel?")
    if not entry:
        questions.insert(0, "How did the attacker first get onto the host?")
    return {
        "executive_summary": summary.strip(), "attack_story": stages, "root_cause_hypothesis": root, "scope_and_impact": scope.strip(),
        "containment_steps": _uniq(contain)[:10], "recommendations": recs[:10], "open_questions": questions[:8],
    }


# --------------------------------------------------------------------------- copilot
INTENTS: dict[str, list[str]] = {
    "entry": ["get in", "got in", "initial", "entry", "start", "begin", "began", "root cause", "first", "patient zero", "delivered", "phish", "origin"],
    "overview": ["what happened", "summary", "summarize", "summarise", "overview", "explain", "tell me", "story", "describe", "brief"],
    "scope": ["scope", "affected", "impact", "how many", "which host", "which system", "machines", "systems", "hosts", "blast radius", "spread"],
    "accounts": ["account", "user", "who", "identity", "logon", "login"],
    "credentials": ["credential", "password", "lsass", "dump", "mimikatz", "hash dump", "steal cred"],
    "timeline": ["when", "timeline", "sequence", "order", "chronolog", "how long", "duration", "time"],
    "iocs": ["ioc", "indicator", "ip", "domain", "hash", "block", "url", "address"],
    "persistence": ["persist", "survive", "reboot", "scheduled", "run key", "service", "autorun", "come back"],
    "c2": ["c2", "command and control", "beacon", "callback", "call home", "external", "connect", "network"],
    "exfil": ["exfil", "data", "steal", "stole", "upload", "leak", "archive", "sent out"],
    "lateral": ["lateral", "move", "moved", "other host", "pivot", "remote", "psexec", "wmi", "winrm"],
    "next": ["next", "should we", "should i", "contain", "respond", "recommend", "fix", "remediat", "mitigat", "stop", "clean"],
    "severity": ["severe", "serious", "bad", "risk", "critical", "priority", "urgent", "worried"],
    "mitre": ["mitre", "att&ck", "attack technique", "technique", "tactic", "ttp"],
    "confidence": ["sure", "confident", "false positive", "certain", "trust", "accurate", "reliable"],
    "evasion": ["evasion", "hide", "cover", "log clear", "cleared", "tamper", "defender", "disable"],
}
TACTIC_FOR_INTENT = {"persistence": {"Persistence"}, "c2": {"Command and Control"}, "exfil": {"Exfiltration", "Collection"},
                     "lateral": {"Lateral Movement"}, "credentials": {"Credential Access"}, "evasion": {"Defense Evasion"}}
SUGGESTED = ["What happened?", "How did the attacker get in?", "What is the scope?", "Which accounts were involved?",
             "Was data stolen?", "What indicators should we block?", "What should we do next?", "How confident are these findings?"]


def classify(question: str) -> list[str]:
    q = " " + re.sub(r"[^a-z0-9&\s]", " ", question.lower()) + " "
    scores: dict[str, int] = {}
    for intent, words in INTENTS.items():
        for w in words:
            if re.search(r"(?<![a-z0-9])" + re.escape(w), q):
                scores[intent] = scores.get(intent, 0) + (2 if " " in w else 1)
    return [i for i, _ in sorted(scores.items(), key=lambda kv: -kv[1])]


def _finding_claims(fs: list[dict], limit: int = 6) -> list[dict]:
    return [_claim(f.get("why_it_fired") or f["title"], "fact", str(f.get("confidence")) if f.get("confidence") in ("low", "medium", "high") else "medium", _ids(f))
            for f in fs[:limit]]


def _event_mentions(brief: dict, question: str) -> tuple[str, list[dict]]:
    """Find a concrete entity in the question (host, user, process, IP, file) and the events that contain it."""
    q = question.lower()
    tokens = sorted({t for t in re.findall(r"[a-z0-9_.\\:-]{3,}", q)}, key=len, reverse=True)
    for tok in tokens:
        if tok in {"what", "which", "when", "where", "does", "did", "the", "and", "was", "were", "about", "show", "tell", "with", "from", "that", "this", "there"}:
            continue
        hits = [e for e in brief.get("events", []) if any(tok in str(v).lower() for k, v in e.items() if k not in ("id", "time", "code", "pid"))]
        if hits:
            return tok, hits
    return "", []


def answer_question(brief: dict, question: str) -> dict:
    fs = ordered_findings(brief)
    if not fs:
        return {"answer_summary": "No findings are available yet. Run detection first, then ask again.", "claims": []}
    intents = classify(question)
    intent = intents[0] if intents else ""
    hosts, users = entities(fs, "host"), entities(fs, "user")
    evs = brief.get("events", [])

    if intent in TACTIC_FOR_INTENT:
        want = TACTIC_FOR_INTENT[intent]
        hit = [f for f in fs if f.get("tactic") in want]
        label = {"persistence": "persistence", "c2": "command-and-control traffic", "exfil": "data staging or exfiltration",
                 "lateral": "lateral movement", "credentials": "credential access", "evasion": "defence evasion"}[intent]
        if not hit:
            return {"answer_summary": f"No {label} was detected by the rules. That is not proof it did not happen: it only means none of the "
                                      "detections for it matched the uploaded logs.",
                    "claims": [_claim(f"No {label} rule fired on the evidence in this case.", "inference", "medium", [])]}
        k = kb(hit[0])
        claims = _finding_claims(hit) + [_claim(f"Interpretation: {k['why']}.", "inference", "medium", _ids(hit[0])),
                                         _claim(f"Suggested action: {k['contain']}", "inference", "medium", [])]
        return {"answer_summary": f"Yes: {len(hit)} finding(s) show {label}, starting at {_hms(finding_time(hit[0], brief))}.", "claims": claims}

    if intent == "entry":
        entry = next((f for f in fs if f.get("tactic") == "Initial Access"), None)
        if entry:
            return {"answer_summary": f"The most likely entry point is that {kb(entry)['action']} at {_hms(finding_time(entry, brief))}. "
                                      "How the file reached the user is not visible in these logs.",
                    "claims": _finding_claims([entry]) + [_claim(f"Hypothesis: this was the start of the intrusion, because it is the earliest finding and "
                                                                 f"later steps follow from it. {kb(entry)['question']}", "inference", "medium", _ids(entry))]}
        return {"answer_summary": f"Unknown. No initial-access rule fired; the earliest suspicious activity is \"{fs[0]['title']}\" at {_hms(finding_time(fs[0], brief))}.",
                "claims": _finding_claims(fs[:1]) + [_claim("The real entry point is at or before this time; collect mail, proxy and VPN logs to find it.", "inference", "low", [])]}

    if intent == "scope":
        ips = external_iocs(brief, ("ip", "domain"))
        host_ids = [e["id"] for e in evs if e.get("host") in hosts][:8]
        claims = [_claim(f"Findings were raised on host(s): {_join(hosts) or 'none'}.", "fact", "high", host_ids)]
        ip_ids = [e["id"] for e in evs if e.get("dst_ip") in ips or e.get("src_ip") in ips or e.get("domain") in ips][:8]
        if ips and ip_ids:
            claims.append(_claim(f"External indicators contacted: {_join(ips[:5])}.", "fact", "medium", ip_ids))
        claims.append(_claim("Scope is limited to the hosts whose logs were uploaded; other systems may be affected.", "inference", "medium", []))
        return {"answer_summary": f"{len(hosts)} host(s) and {len(users)} account(s) are involved across {len({f.get('tactic') for f in fs})} ATT&CK tactics.", "claims": claims}

    if intent == "accounts":
        user_ids = [e["id"] for e in evs if e.get("user") in users][:8]
        claims = [_claim(f"Account(s) associated with findings: {_join(users) or 'none identified'}.", "fact" if user_ids else "inference", "medium", user_ids)]
        if any(f.get("tactic") == "Credential Access" for f in fs):
            claims.append(_claim("Credential access was detected, so other accounts that signed in to the host may also be exposed.", "inference", "medium", []))
        return {"answer_summary": f"{len(users)} account(s) appear in the findings.", "claims": claims}

    if intent == "timeline":
        t0, t1 = finding_time(fs[0], brief), finding_time(fs[-1], brief)
        claims = [_claim(f"{_hms(finding_time(f, brief))}: {f['title']}", "fact", "high", _ids(f)) for f in fs[:10]]
        return {"answer_summary": f"The activity ran from {_hms(t0)} to {_hms(t1)} on {_day(t0)}" + (f", about {_gap(t0, t1)}." if _gap(t0, t1) else "."), "claims": claims}

    if intent == "iocs":
        claims = []
        for typ in ("ip", "domain", "url", "sha256", "md5"):
            vals = external_iocs(brief, (typ,))
            if not vals:
                continue
            ids = [e["id"] for e in evs if any(v in (str(e.get("dst_ip")), str(e.get("src_ip")), str(e.get("domain")), str(e.get("sha256"))) for v in vals)][:8]
            claims.append(_claim(f"{typ.upper()} indicators: {_join(vals[:6])}.", "fact" if ids else "inference", "medium", ids))
        return {"answer_summary": "These indicators were extracted from the evidence. Check them against threat intelligence before blocking business-critical addresses.",
                "claims": claims or [_claim("No external indicators were extracted.", "inference", "medium", [])]}

    if intent == "next":
        story = compose_story(brief)
        claims = [_claim(s, "inference", "medium", []) for s in story["containment_steps"][:6]]
        return {"answer_summary": "Recommended next steps, in priority order (these are suggestions, not facts from the logs).", "claims": claims}

    if intent == "severity":
        sev = overall_severity(fs)
        top = [f for f in fs if f.get("severity") in ("critical", "high")]
        return {"answer_summary": f"Overall severity: {sev.upper()}. {len(top)} of {len(fs)} findings are high or critical.",
                "claims": _finding_claims(top or fs, 4) + [_claim(f"Severity is raised when several high-impact tactics (credential access, lateral movement, exfiltration) appear together.", "inference", "medium", [])]}

    if intent == "mitre":
        claims = [_claim(f"{f.get('technique')} {f.get('technique_name') or ''} ({f.get('tactic')}): {f['title']}", "fact", "high", _ids(f)) for f in fs[:10]]
        return {"answer_summary": f"{len({f.get('technique') for f in fs})} ATT&CK technique(s) across {len({f.get('tactic') for f in fs})} tactic(s).", "claims": claims}

    if intent == "confidence":
        by = {c: [f for f in fs if f.get("confidence") == c] for c in ("high", "medium", "low")}
        claims = _finding_claims(by["low"] + by["medium"], 4)
        claims.append(_claim("Every fact in this workspace cites stored events and is checked by code; rule matches are still heuristics that an analyst should confirm.", "inference", "high", []))
        return {"answer_summary": f"{len(by['high'])} high, {len(by['medium'])} medium and {len(by['low'])} low confidence findings. The lower-confidence ones are listed first for review.", "claims": claims}

    tok, hits = _event_mentions(brief, question)
    if tok and intent != "overview":
        claims = [_claim(f"Event {e['id']} at {_hms(e.get('time'))}: {e.get('type') or 'event'} on {e.get('host') or 'unknown host'}"
                         + (f" by {e['process']}" if e.get("process") else "") + (f" - {e['command_line']}" if e.get("command_line") else ""),
                         "fact", "high", [e["id"]]) for e in hits[:8]]
        related = [f for f in fs if set(_ids(f)) & {e["id"] for e in hits}]
        if related:
            claims.append(_claim(f"'{tok}' is part of {len(related)} finding(s): {_join([f['title'] for f in related[:3]])}.", "fact", "high", _ids(related[0])))
        return {"answer_summary": f"Found {len(hits)} event(s) mentioning '{tok}'.", "claims": claims}

    story = compose_story(brief)
    return {"answer_summary": story["executive_summary"], "claims": _finding_claims(fs, 8)}

