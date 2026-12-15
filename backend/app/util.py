from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any

SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._ -]+")


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def new_id() -> str:
    return uuid.uuid4().hex


def dumps(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, default=str)


def loads(text: str | None, default: Any = None) -> Any:
    if text in (None, ""):
        return default
    try:
        return json.loads(text)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return default


def safe_filename(name: str) -> str:
    """Strip any path components and unsafe characters from an uploaded filename."""
    base = re.split(r"[\\/]", name or "upload")[-1].strip().strip(".")
    base = SAFE_NAME_RE.sub("_", base)
    return (base or "upload")[:150]


def basename(path: str | None) -> str | None:
    if not path:
        return None
    return re.split(r"[\\/]", path.rstrip("\\/"))[-1] or None


def truncate(text: str | None, n: int = 300) -> str | None:
    if text is None:
        return None
    return text if len(text) <= n else text[: n - 1] + "…"
