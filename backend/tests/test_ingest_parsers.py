import hashlib
import io
import zipfile

import pytest

from app import cases, db, ingest
from app.errors import ApiError
from app.parsers import flatten, map_record, parse_ts
from app.parsers.readers import ParserUnavailable, detect_format, read_evtx

from .helpers import case_with_events


# ---------------------------------------------------------------- hashing
def test_sha256_stream_matches_hashlib(tmp_path):
    data = b"incident" * 300_000
    p = tmp_path / "f.bin"
    p.write_bytes(data)
    assert ingest.sha256_file(p) == hashlib.sha256(data).hexdigest()
    digest, size = ingest.sha256_stream(io.BytesIO(data))
    assert digest == hashlib.sha256(data).hexdigest() and size == len(data)


# ---------------------------------------------------------------- timestamps
@pytest.mark.parametrize("raw,expected", [
    ("2026-03-14 09:12:03.412", "2026-03-14T09:12:03.412000Z"),                    # Sysmon UtcTime
    ("2026-03-14T09:12:03.4123456789Z", "2026-03-14T09:12:03.412345Z"),            # Windows SystemTime (9 digits)
    ("2026-03-14T11:12:03+02:00", "2026-03-14T09:12:03.000000Z"),                  # offset converted to UTC
    ("2026-03-14T04:12:03-05:00", "2026-03-14T09:12:03.000000Z"),
    (1773479523, "2026-03-14T09:12:03.000000Z"),                                   # epoch seconds
    ("1773479523000", "2026-03-14T09:12:03.000000Z"),                              # epoch millis
    ("03/14/2026 09:12:03 AM", "2026-03-14T09:12:03.000000Z"),
])
def test_timestamp_normalization(raw, expected):
    assert parse_ts(raw) == expected


@pytest.mark.parametrize("raw", [None, "", "garbage", "2026-13-45 99:99:99", True])
def test_timestamp_invalid_returns_none(raw):
    assert parse_ts(raw) is None


# ---------------------------------------------------------------- field mapping
def test_map_sysmon_process_create():
    ev = map_record(flatten({"UtcTime": "2026-03-14 09:00:00.000", "EventID": 1, "Computer": "WS1", "User": "CORP\\a", "Image": "C:\\x\\evil.exe",
                             "CommandLine": "evil.exe -x", "ParentImage": "C:\\Windows\\explorer.exe", "ProcessId": "0x10", "ParentProcessId": 4,
                             "Hashes": "MD5=AABBCCDDEEFF00112233445566778899,SHA256=" + "AB" * 32}))
    assert ev["event_type"] == "process_create" and ev["process_name"] == "evil.exe" and ev["parent_process_name"] == "explorer.exe"
    assert ev["process_id"] == 16 and ev["hash_sha256"] == "ab" * 32 and ev["hash_md5"].startswith("aabbcc")


def test_map_security_events():
    t = map_record(flatten({"EventID": 4698, "Computer": "H", "SubjectUserName": "bob", "TaskName": "\\Upd",
                            "TaskContent": "<Task><Exec><Command>C:\\t\\a.exe</Command><Arguments>-q</Arguments></Exec></Task>"}))
    assert t["event_type"] == "scheduled_task" and t["extra"]["task_name"] == "\\Upd" and t["extra"]["task_command"] == "C:\\t\\a.exe -q"
    g = map_record(flatten({"EventID": 4732, "SubjectUserName": "bob", "TargetUserName": "Administrators", "MemberName": "carl"}))
    assert g["event_type"] == "group_change" and g["extra"]["group_name"] == "Administrators" and g["user"] == "bob"
    lg = map_record(flatten({"EventID": 4624, "TargetUserName": "alice", "TargetDomainName": "CORP", "LogonType": "3", "IpAddress": "10.0.0.5"}))
    assert lg["event_type"] == "logon" and lg["user"] == "CORP\\alice" and lg["extra"]["logon_type"] == 3 and lg["src_ip"] == "10.0.0.5"
    assert map_record(flatten({"EventID": 1102}))["event_type"] == "log_cleared"


def test_map_nested_winlogbeat_style():
    rec = {"@timestamp": "2026-03-14T09:00:00Z", "winlog": {"event_id": 3, "computer_name": "WS9", "event_data": {"Image": "C:\\a\\b.exe", "DestinationIp": "203.0.113.9", "DestinationPort": "443"}}}
    ev = map_record(flatten(rec))
    assert ev["event_type"] == "network_connect" and ev["host"] == "WS9" and ev["dst_port"] == 443 and ev["process_name"] == "b.exe"


# ---------------------------------------------------------------- full parse paths
def test_jsonl_with_bad_records_is_partial_not_failed(tmp_dir):
    p = tmp_dir / "bad.jsonl"
    p.write_text('{"UtcTime":"2026-03-14 09:00:00.000","EventID":1,"Computer":"A","Image":"C:\\\\a.exe"}\nnot json at all\n[1,2]\n'
                 '{"UtcTime":"2026-03-14 09:00:01.000","EventID":1,"Computer":"A","Image":"C:\\\\b.exe"}\n')
    case = cases.create_case(cases.CaseCreate(title="partial"))
    rec = ingest.register_upload(case["id"], p, ingest.sha256_file(p), p.stat().st_size, "bad.jsonl")[0]
    out = ingest.parse_evidence(rec["id"])
    assert out["parse_status"] == "partial" and out["event_count"] == 2 and "2 of 4" in out["parse_error"]


def test_json_array_csv_xml_and_text(tmp_dir):
    case = cases.create_case(cases.CaseCreate(title="formats"))

    def parse(name, content):
        p = tmp_dir / f"{case['id']}_{name}"
        p.write_text(content)
        rec = ingest.register_upload(case["id"], p, ingest.sha256_file(p), p.stat().st_size, name)[0]
        return ingest.parse_evidence(rec["id"])

    j = parse("a.json", '{"events":[{"UtcTime":"2026-03-14 09:00:00.000","EventID":3,"Computer":"A","DestinationIp":"203.0.113.1","DestinationPort":443}]}')
    assert j["parse_status"] == "parsed" and j["event_count"] == 1
    c = parse("b.csv", "Time,Computer,Image,CommandLine,EventID\n2026-03-14 09:00:00,PC1,C:\\x.exe,x.exe /a,1\n2026-03-14 09:00:05,PC1,C:\\y.exe,y.exe,1\n")
    assert c["parse_status"] == "parsed" and c["event_count"] == 2
    x = parse("c.xml", """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID>
      <TimeCreated SystemTime="2026-03-14T09:00:00.1234567Z"/><Computer>SRV1</Computer><Channel>Microsoft-Windows-Sysmon/Operational</Channel></System>
      <EventData><Data Name="Image">C:\\z.exe</Data><Data Name="CommandLine">z.exe</Data></EventData></Event>""")
    assert x["parse_status"] == "parsed" and x["source_type"] == "sysmon_evtx"
    t = parse("d.txt", "2026-03-14 09:00:00 service started\nsome line without time\n")
    assert t["parse_status"] == "parsed" and t["event_count"] == 2
    rows = db.rows("SELECT host, timestamp FROM events WHERE case_id=? AND raw_ref LIKE 'd.txt%'", (case["id"],))
    assert {r["host"] for r in rows} == {"unknown"} and sum(r["timestamp"] is not None for r in rows) == 1


def test_xml_xxe_is_not_resolved(tmp_dir):
    case = cases.create_case(cases.CaseCreate(title="xxe"))
    secret = tmp_dir / "secret.txt"
    secret.write_text("TOP-SECRET-VALUE")
    p = tmp_dir / "xxe.xml"
    p.write_text(f'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file://{secret}">]><Event><System><EventID>1</EventID><Computer>&e;</Computer></System>'
                 '<EventData><Data Name="Image">C:\\a.exe</Data></EventData></Event>')
    rec = ingest.register_upload(case["id"], p, ingest.sha256_file(p), p.stat().st_size, "xxe.xml")[0]
    ingest.parse_evidence(rec["id"])
    hosts = [r["host"] for r in db.rows("SELECT host FROM events WHERE case_id=?", (case["id"],))]
    assert "TOP-SECRET-VALUE" not in "".join(h or "" for h in hosts)


def test_binary_evtx_without_library_fails_with_helpful_message(tmp_dir):
    try:
        import Evtx  # noqa: F401
        pytest.skip("python-evtx is installed")
    except ImportError:
        pass
    p = tmp_dir / "x.evtx"
    p.write_bytes(b"ElfFile\x00" + b"\x00" * 100)
    assert detect_format(p, "x.evtx") == "evtx"
    with pytest.raises(ParserUnavailable):
        list(read_evtx(p))
    case = cases.create_case(cases.CaseCreate(title="evtx"))
    rec = ingest.register_upload(case["id"], p, ingest.sha256_file(p), p.stat().st_size, "x.evtx")[0]
    out = ingest.parse_evidence(rec["id"])
    assert out["parse_status"] == "failed" and "python-evtx" in out["parse_error"]


def test_events_are_stored_with_raw_json_and_ref(tmp_dir):
    case = case_with_events(tmp_dir, [{"UtcTime": "2026-03-14 09:00:00.000", "EventID": 1, "Computer": "A", "Image": "C:\\a.exe"}])
    r = db.row("SELECT raw_json, raw_ref FROM events WHERE case_id=?", (case["id"],))
    assert '"Image": "C:\\\\a.exe"' in r["raw_json"] and r["raw_ref"].endswith("#0")


# ---------------------------------------------------------------- ZIP safety
def _zip(path, members: dict[str, bytes]):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in members.items():
            z.writestr(name, data)


def test_zip_extracts_members_and_registers_each_with_hash(tmp_dir):
    case = cases.create_case(cases.CaseCreate(title="zip ok"))
    z = tmp_dir / "ok.zip"
    _zip(z, {"logs/a.jsonl": b'{"EventID":1,"Computer":"A","Image":"C:\\\\a.exe","UtcTime":"2026-03-14 09:00:00.000"}\n', "b.txt": b"hello\n"})
    rows = ingest.register_upload(case["id"], z, ingest.sha256_file(z), z.stat().st_size, "ok.zip")
    assert len(rows) == 2 and all(len(r["sha256"]) == 64 and r["parent_evidence_id"] for r in rows)
    parent = db.row("SELECT * FROM evidence_files WHERE case_id=? AND source_type='zip'", (case["id"],))
    assert parent["parse_status"] == "parsed"


def test_zip_slip_names_are_flattened_inside_destination(tmp_dir):
    case = cases.create_case(cases.CaseCreate(title="zip slip"))
    z = tmp_dir / "slip.zip"
    _zip(z, {"../../../escape.txt": b"x", "..\\..\\evil2.txt": b"y", "/abs/path.txt": b"z"})
    rows = ingest.register_upload(case["id"], z, ingest.sha256_file(z), z.stat().st_size, "slip.zip")
    dest_root = ingest.case_dir(case["id"]).resolve()
    assert len(rows) == 3
    for r in rows:
        assert dest_root in __import__("pathlib").Path(r["stored_path"]).resolve().parents
    assert not (tmp_dir.parent / "escape.txt").exists()


def test_zip_limits_file_count(tmp_dir, monkeypatch):
    monkeypatch.setenv("ZIP_MAX_FILES", "3")
    case = cases.create_case(cases.CaseCreate(title="zip many"))
    z = tmp_dir / "many.zip"
    _zip(z, {f"f{i}.txt": b"x" for i in range(5)})
    with pytest.raises(ApiError) as e:
        ingest.register_upload(case["id"], z, ingest.sha256_file(z), z.stat().st_size, "many.zip")
    assert e.value.code == "zip_too_many_files"


def test_zip_bomb_is_rejected(tmp_dir):
    case = cases.create_case(cases.CaseCreate(title="zip bomb"))
    z = tmp_dir / "bomb.zip"
    _zip(z, {"zeros.txt": b"\0" * (12 * 1024 * 1024)})  # ~12 MB of zeros compresses >1000:1
    with pytest.raises(ApiError) as e:
        ingest.register_upload(case["id"], z, ingest.sha256_file(z), z.stat().st_size, "bomb.zip")
    assert e.value.code == "zip_bomb"


def test_zip_total_uncompressed_size_cap(tmp_dir, monkeypatch):
    monkeypatch.setenv("ZIP_MAX_TOTAL_MB", "1")
    case = cases.create_case(cases.CaseCreate(title="zip total"))
    z = tmp_dir / "big.zip"
    import os
    _zip(z, {"a.bin": os.urandom(700_000), "b.bin": os.urandom(700_000)})
    with pytest.raises(ApiError) as e:
        ingest.register_upload(case["id"], z, ingest.sha256_file(z), z.stat().st_size, "big.zip")
    assert e.value.code == "zip_too_large"


def test_zip_nested_archives_and_garbage(tmp_dir):
    case = cases.create_case(cases.CaseCreate(title="zip nested"))
    z = tmp_dir / "nested.zip"
    _zip(z, {"inner.zip": b"PK", "ok.txt": b"fine\n"})
    rows = ingest.register_upload(case["id"], z, ingest.sha256_file(z), z.stat().st_size, "nested.zip")
    assert [r["filename"].split("_", 1)[-1] for r in rows] == ["ok.txt"]  # nested archive not recursed


def test_upload_size_limit(monkeypatch):
    import asyncio
    monkeypatch.setenv("MAX_UPLOAD_MB", "0.001")  # ~1 KB

    class Up:
        filename = "big.bin"
        def __init__(self): self.sent = False
        async def read(self, n):
            if self.sent:
                return b""
            self.sent = True
            return b"x" * 5000

    cid = cases.create_case(cases.CaseCreate(title="limit"))["id"]
    with pytest.raises(ApiError) as e:
        asyncio.run(ingest.save_upload_stream(cid, Up()))
    assert e.value.status == 413


# ------------------------------------------------------------------ channel-aware event typing (found on EVTX-ATTACK-SAMPLES)
SYSMON = "Microsoft-Windows-Sysmon/Operational"


@pytest.mark.parametrize("code,expected", [(1, "process_create"), (5, "process_terminate"), (8, "remote_thread"),
                                           (18, "pipe_event"), (7, "image_load"), (10, "process_access")])
def test_sysmon_ids_are_not_all_process_starts(code, expected):
    ev = map_record(flatten({"EventID": code, "Channel": SYSMON, "Image": "C:\\Windows\\System32\\rundll32.exe", "UtcTime": "2026-01-01 00:00:00"}))
    assert ev["event_type"] == expected


def test_same_event_id_in_another_channel_is_not_sysmon():
    ev = map_record(flatten({"EventID": 3, "Channel": "Microsoft-Windows-Bits-Client/Operational", "Image": "C:\\x.exe"}))
    assert ev["event_type"] == "other"
    ev = map_record(flatten({"EventID": 4104, "Channel": "Microsoft-Windows-PowerShell/Operational", "Path": "C:\\a.ps1"}))
    assert ev["event_type"] == "other"


def test_records_without_channel_keep_best_effort_typing():
    assert map_record(flatten({"EventID": 1, "Image": "C:\\a.exe"}))["event_type"] == "process_create"
    assert map_record(flatten({"Image": "C:\\a.exe", "CommandLine": "a.exe /x"}))["event_type"] == "process_create"


def test_security_4688_process_ids_are_not_swapped():
    ev = map_record(flatten({"EventID": 4688, "Channel": "Security", "NewProcessName": "C:\\Windows\\System32\\cmd.exe",
                             "NewProcessId": "0x1a2", "ProcessId": "0x10", "ParentProcessName": "C:\\Windows\\explorer.exe"}))
    assert (ev["event_type"], ev["process_id"], ev["parent_process_id"], ev["parent_process_name"]) == ("process_create", 0x1a2, 0x10, "explorer.exe")
