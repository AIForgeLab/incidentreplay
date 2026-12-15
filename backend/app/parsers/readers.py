"""Format readers. Each yields (index, record|None, error|None) so one bad record never kills a file."""
from __future__ import annotations

import csv
import json
import re
from pathlib import Path
from typing import Iterator

from lxml import etree

Record = tuple[int, dict | None, str | None]


class ParserUnavailable(Exception):
    """A required third-party library is not installed."""


def detect_format(path: Path, filename: str) -> str:
    ext = filename.lower().rsplit(".", 1)[-1] if "." in filename else ""
    if ext == "evtx":
        return "evtx"
    if ext in ("jsonl", "ndjson"):
        return "json"
    if ext == "json":
        return "json"
    if ext == "csv":
        return "csv"
    if ext == "xml":
        return "xml"
    if ext in ("txt", "log"):
        return "text"
    with open(path, "rb") as fh:
        head = fh.read(4096)
    if head.startswith(b"ElfFile\x00"):
        return "evtx"
    stripped = head.lstrip(b"\xef\xbb\xbf \r\n\t")
    if stripped.startswith(b"<"):
        return "xml"
    if stripped.startswith((b"{", b"[")):
        return "json"
    first = head.split(b"\n", 1)[0]
    if first.count(b",") >= 2 and re.search(rb"[A-Za-z_]{3,}", first):
        return "csv"
    return "text"


def read_json(path: Path) -> Iterator[Record]:
    with open(path, "r", encoding="utf-8-sig", errors="replace") as fh:
        first = ""
        for line in fh:
            if line.strip():
                first = line
                break
        fh.seek(0)
        jsonl_mode = False
        if first.strip().startswith("{"):
            try:
                json.loads(first)
                jsonl_mode = True
            except ValueError:
                jsonl_mode = False
        if jsonl_mode:
            for i, line in enumerate(fh):
                if not line.strip():
                    continue
                try:
                    obj = json.loads(line)
                except ValueError as exc:
                    yield i, None, f"line {i + 1}: invalid JSON ({exc})"
                    continue
                if isinstance(obj, dict):
                    yield i, obj, None
                else:
                    yield i, None, f"line {i + 1}: not a JSON object"
            return
        try:
            data = json.load(fh)
        except ValueError as exc:
            yield 0, None, f"invalid JSON document ({exc})"
            return
    if isinstance(data, dict):
        for key in ("events", "Events", "records", "Records", "hits", "items", "data"):
            if isinstance(data.get(key), list):
                data = data[key]
                break
        else:
            data = [data]
    if not isinstance(data, list):
        yield 0, None, "JSON document is not an object or array"
        return
    for i, obj in enumerate(data):
        if isinstance(obj, dict):
            yield i, obj, None
        else:
            yield i, None, f"record {i}: not a JSON object"


def read_csv(path: Path) -> Iterator[Record]:
    csv.field_size_limit(10_000_000)
    with open(path, "r", encoding="utf-8-sig", errors="replace", newline="") as fh:
        sample = fh.read(8192)
        fh.seek(0)
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
        except csv.Error:
            dialect = csv.excel
        reader = csv.DictReader(fh, dialect=dialect)
        for i, rec in enumerate(reader):
            try:
                clean = {str(k).strip().lower().replace(" ", ""): v for k, v in rec.items() if k is not None}
                yield i, clean, None
            except Exception as exc:  # pragma: no cover - defensive
                yield i, None, f"row {i + 2}: {exc}"


def read_text(path: Path) -> Iterator[Record]:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for i, line in enumerate(fh):
            if line.strip():
                yield i, {"message": line.rstrip("\n")}, None


def _event_to_rec(elem: etree._Element) -> dict:
    rec: dict = {}
    for child in elem.iter():
        tag = etree.QName(child).localname if isinstance(child.tag, str) else ""
        if tag == "EventID" and child.text:
            rec["EventID"] = child.text.strip()
        elif tag == "TimeCreated":
            rec["SystemTime"] = child.get("SystemTime")
        elif tag == "Computer" and child.text:
            rec["Computer"] = child.text.strip()
        elif tag == "Channel" and child.text:
            rec["Channel"] = child.text.strip()
        elif tag == "Provider":
            rec["Provider"] = child.get("Name")
        elif tag == "Data":
            name = child.get("Name")
            if name:
                rec[name] = (child.text or "").strip()
    return rec


def read_xml(path: Path) -> Iterator[Record]:
    """Windows event XML (e.g. `wevtutil qe Security /f:xml`). XXE and network access are disabled."""
    raw = path.read_bytes()
    text = raw.decode("utf-8-sig", errors="replace")
    text = re.sub(r"<\?xml[^>]*\?>", "", text)
    wrapped = ("<root>" + text + "</root>").encode("utf-8")
    parser = etree.XMLParser(recover=True, resolve_entities=False, no_network=True, huge_tree=False)
    root = etree.fromstring(wrapped, parser=parser)
    if root is None:
        yield 0, None, "could not parse XML"
        return
    i = 0
    for elem in root.iter():
        if isinstance(elem.tag, str) and etree.QName(elem).localname == "Event":
            try:
                yield i, _event_to_rec(elem), None
            except Exception as exc:  # pragma: no cover - defensive
                yield i, None, f"event {i}: {exc}"
            i += 1


def read_evtx(path: Path) -> Iterator[Record]:
    """Binary EVTX via the optional `python-evtx` package (NOTE: untested in this repo's CI sandbox)."""
    try:
        from Evtx.Evtx import Evtx  # type: ignore[import-not-found]
    except ImportError as exc:
        raise ParserUnavailable(
            "Binary .evtx parsing needs the 'python-evtx' package (pip install python-evtx). "
            "Alternatively export the log to XML or JSON first: "
            "`wevtutil qe Security /f:xml > security.xml`."
        ) from exc
    with Evtx(str(path)) as log:
        for i, record in enumerate(log.records()):
            try:
                elem = etree.fromstring(record.xml().encode("utf-8"))
                yield i, _event_to_rec(elem), None
            except Exception as exc:
                yield i, None, f"record {i}: {exc}"


READERS = {"json": read_json, "csv": read_csv, "text": read_text, "xml": read_xml, "evtx": read_evtx}
