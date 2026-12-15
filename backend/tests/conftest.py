import json
import os
import socket
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND))

_TMP = tempfile.mkdtemp(prefix="ir_tests_")
os.environ["INCIDENTREPLAY_DB"] = os.path.join(_TMP, "test.db")
os.environ["INCIDENTREPLAY_STORAGE"] = os.path.join(_TMP, "storage")
os.environ["LLM_PROVIDER"] = "offline"
os.environ.pop("ANTHROPIC_API_KEY", None)

from app import db  # noqa: E402


@pytest.fixture(scope="session", autouse=True)
def _db():
    db.configure(os.environ["INCIDENTREPLAY_DB"])
    yield


@pytest.fixture(scope="session")
def tmp_dir():
    return Path(_TMP)


class Client:
    def __init__(self, base: str):
        self.base = base

    def call(self, method: str, path: str, json_body=None, files=None, raw=False):
        url = self.base + path
        data, headers = None, {}
        if files is not None:
            boundary = "----ir" + uuid.uuid4().hex
            parts = []
            for name, content in files:
                parts.append(f"--{boundary}\r\nContent-Disposition: form-data; name=\"files\"; filename=\"{name}\"\r\nContent-Type: application/octet-stream\r\n\r\n".encode() + content + b"\r\n")
            data = b"".join(parts) + f"--{boundary}--\r\n".encode()
            headers["content-type"] = f"multipart/form-data; boundary={boundary}"
        elif json_body is not None:
            data = json.dumps(json_body).encode()
            headers["content-type"] = "application/json"
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                body = r.read()
                return r.status, (body if raw else (json.loads(body) if body else None))
        except urllib.error.HTTPError as e:
            body = e.read()
            return e.code, (body if raw else (json.loads(body) if body else None))

    def get(self, path, **kw):
        return self.call("GET", path, **kw)

    def post(self, path, body=None, **kw):
        return self.call("POST", path, json_body=body if body is not None else {}, **kw)

    def patch(self, path, body):
        return self.call("PATCH", path, json_body=body)

    def delete(self, path):
        return self.call("DELETE", path)

    def wait_parsed(self, case_id: str, timeout: float = 30):
        end = time.time() + timeout
        while time.time() < end:
            _, files = self.get(f"/api/v1/cases/{case_id}/evidence")
            if files and all(f["parse_status"] not in ("pending",) for f in files):
                return files
            time.sleep(0.1)
        raise AssertionError("parsing did not finish")


@pytest.fixture(scope="session")
def client():
    import uvicorn
    from app.api import create_app

    app = create_app(os.environ["INCIDENTREPLAY_DB"])
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    yield Client(f"http://127.0.0.1:{port}")
    server.should_exit = True
    t.join(timeout=5)
