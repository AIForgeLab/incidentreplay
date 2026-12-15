"""Shared normalization: timestamps, field aliasing and the Sysmon/Security event-code maps."""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from ..util import basename

TS_FMT = "%Y-%m-%dT%H:%M:%S.%fZ"

VALID_TYPES = {
    "process_create", "network_connect", "file_create", "registry_set", "logon", "logon_failed",
    "scheduled_task", "service_install", "group_change", "log_cleared", "process_access",
    "dns_query", "time_change", "other",
    # Sysmon event types that must not be mistaken for process starts
    "process_terminate", "remote_thread", "image_load", "driver_load", "pipe_event", "wmi_event", "file_delete",
    "file_timestomp", "file_stream", "raw_access_read", "process_tampering", "clipboard",
}

SYSMON_TYPES = {
    1: "process_create", 2: "file_timestomp", 3: "network_connect", 5: "process_terminate", 6: "driver_load", 7: "image_load",
    8: "remote_thread", 9: "raw_access_read", 10: "process_access", 11: "file_create", 12: "registry_set", 13: "registry_set",
    14: "registry_set", 15: "file_stream", 17: "pipe_event", 18: "pipe_event", 19: "wmi_event", 20: "wmi_event", 21: "wmi_event",
    22: "dns_query", 23: "file_delete", 24: "clipboard", 25: "process_tampering", 26: "file_delete",
}
SECURITY_CHANNELS = ("security", "system")
SECURITY_TYPES = {
    4624: "logon", 4625: "logon_failed", 4688: "process_create", 4698: "scheduled_task",
    4697: "service_install", 7045: "service_install", 4732: "group_change", 4728: "group_change",
    4756: "group_change", 1102: "log_cleared", 104: "log_cleared", 4616: "time_change",
}


# ----------------------------------------------------------------------------- timestamps
def parse_ts(value: Any) -> str | None:
    """Normalize many timestamp shapes to UTC ISO-8601 with microseconds and a trailing Z.

    Naive timestamps are assumed to be UTC (Sysmon's UtcTime is already UTC).
    Returns None when the value cannot be understood.
    """
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)) or (isinstance(value, str) and re.fullmatch(r"\d{9,13}(\.\d+)?", value.strip())):
        x = float(value)
        if x > 1e11:  # milliseconds
            x /= 1000.0
        try:
            return datetime.fromtimestamp(x, tz=timezone.utc).strftime(TS_FMT)
        except (OverflowError, OSError, ValueError):
            return None
    s = str(value).strip()
    m = re.match(r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:[.,](\d+))?\s*(Z|[+-]\d{2}:?\d{2})?$", s, re.I)
    if m:
        frac = (m.group(3) or "0")[:6].ljust(6, "0")  # Windows SystemTime has 7-9 digits
        try:
            dt = datetime.strptime(f"{m.group(1)}T{m.group(2)}.{frac}", "%Y-%m-%dT%H:%M:%S.%f")
        except ValueError:
            return None
        tz = m.group(4)
        if tz and tz.upper() != "Z":
            mm = re.match(r"^([+-])(\d{2}):?(\d{2})$", tz)
            if mm:
                off = timedelta(hours=int(mm.group(2)), minutes=int(mm.group(3)))
                dt = dt - off if mm.group(1) == "+" else dt + off
        return dt.strftime(TS_FMT)
    for fmt in ("%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y %H:%M:%S", "%d/%b/%Y:%H:%M:%S"):
        try:
            return datetime.strptime(s, fmt).strftime(TS_FMT)
        except ValueError:
            continue
    return None


def ts_to_epoch(ts: str | None) -> float | None:
    if not ts:
        return None
    try:
        return datetime.strptime(ts, TS_FMT).replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return None


# ----------------------------------------------------------------------------- helpers
def to_int(v: Any) -> int | None:
    if v is None or v == "":
        return None
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    try:
        s = str(v).strip()
        return int(s, 16) if s.lower().startswith("0x") else int(float(s))
    except (ValueError, TypeError):
        return None


def _s(v: Any) -> str | None:
    if v is None:
        return None
    s = str(v).strip()
    return s if s and s not in ("-", "null", "None") else None


def flatten(rec: dict) -> dict:
    """Flatten nested records (winlogbeat/ECS/EvtxECmd style) into lower-cased leaf keys.

    EventData-like blocks win over other keys; first occurrence wins afterwards.
    """
    flat: dict[str, Any] = {}

    def collect(d: dict, out: dict) -> None:
        for k, v in d.items():
            lk = str(k).lower()
            if isinstance(v, dict):
                collect(v, out)
            elif isinstance(v, list) and v and all(isinstance(x, dict) and ("Name" in x or "name" in x) for x in v):
                for x in v:
                    nm = x.get("Name", x.get("name"))
                    out.setdefault(str(nm).lower(), x.get("#text", x.get("text", x.get("value"))))
            else:
                out.setdefault(lk, v)

    def find(d: Any, names: set[str]) -> list[dict]:
        found: list[dict] = []
        if isinstance(d, dict):
            for k, v in d.items():
                if str(k).lower() in names and isinstance(v, dict):
                    found.append(v)
                else:
                    found.extend(find(v, names))
        return found

    for block in find(rec, {"eventdata", "event_data"}):
        collect(block, flat)
    collect(rec, flat)
    return flat


def _first(flat: dict, names: tuple[str, ...]) -> Any:
    for n in names:
        v = flat.get(n)
        if v not in (None, "", "-"):
            return v
    return None


HASH_RE = re.compile(r"(MD5|SHA256|SHA1)=([0-9A-Fa-f]{32,64})")
TASK_CMD_RE = re.compile(r"<Command>(.*?)</Command>", re.S | re.I)
TASK_ARG_RE = re.compile(r"<Arguments>(.*?)</Arguments>", re.S | re.I)


def map_record(flat: dict) -> dict:
    """Map one flattened record to the NormalizedEvent column dict (without ids/raw)."""
    g = lambda *names: _first(flat, names)  # noqa: E731

    code = to_int(g("eventid", "event_id", "eventcode", "event_code", "id"))
    explicit_type = _s(g("event_type", "eventtype_normalized"))
    ts = parse_ts(g("utctime", "systemtime", "timecreated", "@timestamp", "timestamp", "time", "datetime", "eventtime", "date"))

    ev: dict[str, Any] = {
        "timestamp": ts,
        "host": _s(g("computer", "computername", "computer_name", "hostname", "host", "workstationname", "machine")),
        "user": None,
        "event_code": code,
        "event_type": None,
        "process_path": None, "process_name": None, "process_id": None,
        "parent_process_path": None, "parent_process_name": None, "parent_process_id": None,
        "command_line": _s(g("commandline", "command_line", "processcommandline", "cmdline")),
        "file_path": _s(g("targetfilename", "file_path", "filepath", "filename_full", "path")),
        "registry_key": _s(g("targetobject", "registry_key", "registrykey")),
        "src_ip": _s(g("sourceip", "src_ip", "sourceaddress", "ipaddress", "source_ip")),
        "dst_ip": _s(g("destinationip", "dst_ip", "destinationaddress", "destip", "destination_ip")),
        "dst_port": to_int(g("destinationport", "dst_port", "destport", "destination_port")),
        "domain": _s(g("destinationhostname", "queryname", "domain", "dns_name", "url_domain")),
        "hash_md5": None, "hash_sha256": None,
        "target_image": _s(g("targetimage", "target_image")),
    }
    extra: dict[str, Any] = {}
    channel = (_s(g("channel")) or "").lower()

    # --- process / parent
    image = _s(g("image", "newprocessname", "process_path", "processpath", "exe", "executable", "processimage", "sourceimage"))
    ev["process_path"] = image
    ev["process_name"] = basename(image) or _s(g("process_name", "processname_short"))
    ev["process_id"] = to_int(g("processid", "newprocessid", "pid", "sourceprocessid"))
    pimg = _s(g("parentimage", "parentprocessname", "parent_process", "parentimage_path", "parent_process_path"))
    ev["parent_process_path"] = pimg
    ev["parent_process_name"] = basename(pimg)
    ev["parent_process_id"] = to_int(g("parentprocessid", "ppid", "creatorprocessid", "parent_process_id"))

    # --- user (logons use the target account; everything else the acting account)
    dom = _s(g("subjectdomainname"))
    if code in (4624, 4625):
        u, d = _s(g("targetusername")), _s(g("targetdomainname"))
        ev["user"] = f"{d}\\{u}" if (u and d and d not in ("-", "NT AUTHORITY")) else u
    else:
        u = _s(g("user", "username", "accountname", "subjectusername", "user_name"))
        ev["user"] = f"{dom}\\{u}" if (u and dom and "\\" not in u and dom != "-" and not g("user", "username")) else u

    # --- hashes
    hashes = _s(g("hashes"))
    if hashes:
        for kind, val in HASH_RE.findall(hashes):
            if kind.upper() == "MD5":
                ev["hash_md5"] = val.lower()
            elif kind.upper() == "SHA256":
                ev["hash_sha256"] = val.lower()
    ev["hash_md5"] = ev["hash_md5"] or (_s(g("md5", "hash_md5")) or "").lower() or None
    ev["hash_sha256"] = ev["hash_sha256"] or (_s(g("sha256", "hash_sha256")) or "").lower() or None

    # --- event-specific enrichment
    if code == 10 or flat.get("targetimage"):
        extra["granted_access"] = _s(g("grantedaccess"))
        extra["call_trace"] = _s(g("calltrace"))
    if code == 4624 or code == 4625:
        extra["logon_type"] = to_int(g("logontype"))
        extra["workstation"] = _s(g("workstationname"))
    if code == 4698:
        extra["task_name"] = _s(g("taskname"))
        content = _s(g("taskcontent")) or ""
        cmd = TASK_CMD_RE.search(content)
        arg = TASK_ARG_RE.search(content)
        if cmd:
            extra["task_command"] = (cmd.group(1).strip() + " " + (arg.group(1).strip() if arg else "")).strip()
        ev["user"] = _s(g("subjectusername")) or ev["user"]
    if code in (4732, 4728, 4756):
        extra["group_name"] = _s(g("targetusername"))
        extra["member"] = _s(g("membername", "membersid"))
        extra["actor"] = _s(g("subjectusername"))
        ev["user"] = extra["actor"] or ev["user"]
    if code in (7045, 4697):
        extra["service_name"] = _s(g("servicename"))
        extra["service_path"] = _s(g("imagepath", "servicefilename"))
    if code in (1102, 104):
        ev["user"] = _s(g("subjectusername")) or ev["user"]
    if code == 4616:
        extra["previous_time"] = _s(g("previoustime"))
        extra["new_time"] = _s(g("newtime"))
        extra["changing_process"] = _s(g("processname"))
        ev["process_path"] = ev["process_path"] or extra["changing_process"]
        ev["process_name"] = ev["process_name"] or basename(extra["changing_process"])
    if code == 4688 and (not channel or channel == "security"):
        # Security 4688: ProcessId is the CREATOR (parent); NewProcessId is the new process
        ev["process_id"] = to_int(g("newprocessid")) if g("newprocessid") is not None else ev["process_id"]
        ev["parent_process_id"] = to_int(g("processid")) if g("newprocessid") is not None else ev["parent_process_id"]
        ppath = _s(g("parentprocessname"))
        if ppath:
            ev["parent_process_path"], ev["parent_process_name"] = ppath, basename(ppath)
    if code in (12, 13, 14):
        extra["registry_action"] = _s(g("eventtype"))
        extra["details"] = _s(g("details"))
    if code == 22:
        extra["query_results"] = _s(g("queryresults"))
    if flat.get("parentcommandline"):
        extra["parent_command_line"] = _s(flat.get("parentcommandline"))
    if flat.get("message") and not extra.get("message"):
        extra["message"] = _s(flat.get("message"))
    ev["extra"] = {k: v for k, v in extra.items() if v is not None}

    # --- event type
    # Event IDs are only unique within a log channel (BITS event 3 is not Sysmon event 3), so the tables apply only to their
    # own channel. Records without a channel (generic JSON/CSV exports) keep the previous best-effort behaviour.
    etype = SYSMON_TYPES.get(code) if code is not None and code < 100 and (not channel or "sysmon" in channel) else None
    if not etype and code is not None and (not channel or channel in SECURITY_CHANNELS):
        etype = SECURITY_TYPES.get(code)
    if not etype and explicit_type in VALID_TYPES:
        etype = explicit_type
    if not etype and channel:
        etype = "other"  # known log channel, unmapped event ID: do not guess from field names
    if not etype:
        if ev["dst_ip"] or ev["dst_port"]:
            etype = "network_connect"
        elif ev["command_line"] or ev["process_path"]:
            etype = "process_create"
        elif ev["registry_key"]:
            etype = "registry_set"
        elif ev["file_path"]:
            etype = "file_create"
        else:
            etype = "other"
    ev["event_type"] = etype
    return ev


def map_text_line(line: str) -> dict:
    ts = None
    m = re.match(r"^\s*(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)", line)
    if m:
        ts = parse_ts(m.group(1))
    return {
        "timestamp": ts, "host": None, "user": None, "event_type": "other", "event_code": None,
        "process_path": None, "process_name": None, "process_id": None, "parent_process_path": None,
        "parent_process_name": None, "parent_process_id": None, "command_line": None, "file_path": None,
        "registry_key": None, "src_ip": None, "dst_ip": None, "dst_port": None, "domain": None,
        "hash_md5": None, "hash_sha256": None, "target_image": None, "extra": {"message": line.strip()[:2000]},
    }


def raw_dumps(rec: Any) -> str:
    return json.dumps(rec, ensure_ascii=False, default=str)[:200_000]
