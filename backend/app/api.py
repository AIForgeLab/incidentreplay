"""HTTP API (Starlette). All routes live under /api/v1 and return JSON; errors use {"error": {"code", "message"}}."""
from __future__ import annotations

import functools
import json
import logging
from typing import Literal

from pydantic import BaseModel, Field, ValidationError
from starlette.applications import Starlette
from starlette.background import BackgroundTasks
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException
from starlette.middleware import Middleware
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import FileResponse, HTMLResponse, JSONResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from . import cases as case_svc
from . import db, demo, events as ev_svc, ingest
from .ai import copilot, story
from .ai.pipeline import rate_limiter
from .config import FRONTEND, load_dotenv, settings
from .detection import chain as chain_svc
from .detection import engine as det
from .detection import iocs as ioc_svc
from .errors import ApiError, bad_request, not_found
from .reports import service as report_svc
from .util import dumps, loads, now_iso

log = logging.getLogger("incidentreplay.api")
VERSION = "1.0.0"
P = "/api/v1"


def api(fn):
    """Wrap a sync handler: parse JSON body, run in a worker thread, render dict results, map errors."""

    @functools.wraps(fn)
    async def wrapper(request: Request):
        try:
            body = None
            if request.method in ("POST", "PATCH", "PUT"):
                raw = await request.body()
                if raw:
                    try:
                        body = json.loads(raw)
                    except ValueError as exc:
                        raise bad_request("request body is not valid JSON", "invalid_json") from exc
            result = await run_in_threadpool(fn, request, body)
            if isinstance(result, Response):
                return result
            status, payload = result if isinstance(result, tuple) else (200, result)
            return JSONResponse(payload, status_code=status)
        except ApiError as exc:
            return JSONResponse({"error": {"code": exc.code, "message": exc.message}}, status_code=exc.status)
        except ValidationError as exc:
            msg = "; ".join(f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors())
            return JSONResponse({"error": {"code": "validation_error", "message": msg}}, status_code=422)
        except Exception:  # pragma: no cover - last resort
            log.exception("unhandled error in %s", fn.__name__)
            return JSONResponse({"error": {"code": "internal_error", "message": "An unexpected error occurred. Check the server log."}}, status_code=500)

    return wrapper


def qp(request: Request) -> dict[str, str]:
    return dict(request.query_params)


def pid(request: Request, name: str = "id") -> str:
    return request.path_params[name]


def ensure_case(case_id: str) -> None:
    if not db.scalar("SELECT 1 FROM cases WHERE id=?", (case_id,)):
        raise not_found("case")


# ----------------------------------------------------------------------------- system
@api
def health(request, body):
    return {"status": "ok", "version": VERSION, "llm_provider": settings.llm_provider, "api_key_configured": settings.llm_key_configured,
            "max_upload_mb": settings.max_upload_bytes // (1024 * 1024)}


@api
def rules_list(request, body):
    return [{"id": r.id, "name": r.name, "description": r.description, "tactic": r.tactic, "technique": r.technique, "severity": r.severity,
             "doc": (r.__doc__ or "").strip()} for r in det.all_rules()]


@api
def demo_load(request, body):
    return 201, demo.load_demo_case()


# ----------------------------------------------------------------------------- cases
@api
def cases_create(request, body):
    return 201, case_svc.create_case(case_svc.CaseCreate.model_validate(body or {}))


@api
def cases_list(request, body):
    return case_svc.list_cases()


@api
def cases_get(request, body):
    return case_svc.get_case(pid(request))


@api
def cases_patch(request, body):
    return case_svc.patch_case(pid(request), case_svc.CasePatch.model_validate(body or {}))


@api
def cases_delete(request, body):
    case_svc.delete_case(pid(request))
    return 200, {"deleted": True}


# ----------------------------------------------------------------------------- evidence
async def evidence_upload(request: Request):
    try:
        case_id = pid(request)
        await run_in_threadpool(ensure_case, case_id)
        form = await request.form()
        uploads = [u for key in ("files", "file") for u in form.getlist(key) if hasattr(u, "filename")]
        if not uploads:
            raise bad_request("no files in the request (use multipart field 'files')", "no_files")
        created: list[dict] = []
        tasks = BackgroundTasks()
        for up in uploads:
            path, sha, size, name = await ingest.save_upload_stream(case_id, up)
            rows = await run_in_threadpool(ingest.register_upload, case_id, path, sha, size, name)
            for r in rows:
                created.append(r)
                tasks.add_task(ingest.parse_evidence, r["id"])
        return JSONResponse({"evidence": created}, status_code=202, background=tasks)
    except ApiError as exc:
        return JSONResponse({"error": {"code": exc.code, "message": exc.message}}, status_code=exc.status)


@api
def evidence_list(request, body):
    ensure_case(pid(request))
    return db.rows("SELECT * FROM evidence_files WHERE case_id=? ORDER BY uploaded_at", (pid(request),))


@api
def evidence_get(request, body):
    r = db.row("SELECT * FROM evidence_files WHERE id=?", (pid(request),))
    if not r:
        raise not_found("evidence file")
    return r


# ----------------------------------------------------------------------------- events
@api
def events_list(request, body):
    ensure_case(pid(request))
    return ev_svc.query_events(pid(request), qp(request))


@api
def events_stats(request, body):
    ensure_case(pid(request))
    return ev_svc.stats(pid(request), qp(request))


@api
def events_get(request, body):
    e = ev_svc.get_event(int(pid(request)))
    if not e:
        raise not_found("event")
    return e


# ----------------------------------------------------------------------------- detection
@api
def detect(request, body):
    ensure_case(pid(request))
    return det.run_detection(pid(request))


@api
def findings_list(request, body):
    ensure_case(pid(request))
    q = qp(request)
    return det.list_findings(pid(request), q.get("severity"), q.get("tactic"), q.get("status"))


@api
def findings_stats(request, body):
    ensure_case(pid(request))
    return det.findings_stats(pid(request))


class FindingPatch(BaseModel):
    analyst_status: Literal["pending", "accepted", "rejected", "edited"] | None = None
    title: str | None = Field(default=None, min_length=1, max_length=300)
    severity: Literal["info", "low", "medium", "high", "critical"] | None = None
    analyst_notes: str | None = Field(default=None, max_length=5000)
    who: str = Field(default="analyst", max_length=120)


@api
def findings_get(request, body):
    r = db.row("SELECT * FROM findings WHERE id=?", (pid(request),))
    if not r:
        raise not_found("finding")
    f = det.finding_out(r)
    f["events"] = ev_svc.events_by_ids(f["case_id"], f["evidence_event_ids"])
    f["audit"] = db.rows("SELECT who, at, field, old_value, new_value FROM finding_audit WHERE finding_id=? ORDER BY id", (f["id"],))
    return f


@api
def findings_patch(request, body):
    r = db.row("SELECT * FROM findings WHERE id=?", (pid(request),))
    if not r:
        raise not_found("finding")
    patch = FindingPatch.model_validate(body or {})
    changes = patch.model_dump(exclude_unset=True, exclude={"who"})
    content_changed = any(k in changes and changes[k] != r[k] for k in ("title", "severity", "analyst_notes"))
    if content_changed and "analyst_status" not in changes:
        changes["analyst_status"] = "edited"
    now = now_iso()
    for field, new in changes.items():
        if new != r[field]:
            db.run("INSERT INTO finding_audit (finding_id, who, at, field, old_value, new_value) VALUES (?,?,?,?,?,?)", (r["id"], patch.who, now, field, r[field], new))
    if changes:
        sets = ", ".join(f"{k}=?" for k in changes)
        db.run(f"UPDATE findings SET {sets}, updated_at=? WHERE id=?", [*changes.values(), now, r["id"]])
    det.rebuild_derived(r["case_id"])  # chain + IOCs depend on review status
    return findings_get.__wrapped__(request, None)  # type: ignore[attr-defined]


@api
def chain_get(request, body):
    ensure_case(pid(request))
    return chain_svc.load_chains(pid(request))


@api
def iocs_list(request, body):
    ensure_case(pid(request))
    return ioc_svc.list_iocs(pid(request), qp(request).get("type"))


@api
def iocs_export(request, body):
    ensure_case(pid(request))
    q = qp(request)
    fmt = q.get("format", "csv").lower()
    if fmt not in ("csv", "json"):
        raise bad_request("format must be csv or json")
    content, ctype = ioc_svc.export_iocs(pid(request), fmt, defanged=q.get("defang", "1") not in ("0", "false"))
    return Response(content, media_type=ctype, headers={"Content-Disposition": f'attachment; filename="iocs.{fmt}"'})


# ----------------------------------------------------------------------------- AI
@api
def ai_status(request, body):
    return {"provider": settings.llm_provider, "model": settings.llm_model if settings.sends_data_off_machine else "incidentreplay-narrative-engine-1",
            "api_key_configured": settings.llm_key_configured, "sends_data_off_machine": settings.sends_data_off_machine}


@api
def ai_preview(request, body):
    return story.ai_preview(pid(request))


@api
def story_generate(request, body):
    ensure_case(pid(request))
    rate_limiter.check()
    return 201, story.generate_story(pid(request))


@api
def story_get(request, body):
    ensure_case(pid(request))
    v = qp(request).get("version")
    return story.get_story(pid(request), int(v) if v and v.isdigit() else None)


class ClaimPatch(BaseModel):
    claim_key: str
    status: Literal["accepted", "rejected", "edited", "pending"]
    edited_text: str | None = Field(default=None, max_length=4000)
    who: str = "analyst"


@api
def story_claim_patch(request, body):
    ensure_case(pid(request))
    p = ClaimPatch.model_validate(body or {})
    return story.set_claim_review(pid(request), p.claim_key, p.status, p.edited_text, p.who)


class AskBody(BaseModel):
    question: str = Field(min_length=1, max_length=1000)


@api
def copilot_ask(request, body):
    ensure_case(pid(request))
    rate_limiter.check()
    return copilot.ask(pid(request), AskBody.model_validate(body or {}).question)


# ----------------------------------------------------------------------------- reports
class ReportBody(BaseModel):
    mode: Literal["executive", "technical"] = "technical"
    format: Literal["pdf", "docx", "html"] = "pdf"
    include_unverified: bool = False


@api
def report_preview(request, body):
    ensure_case(pid(request))
    q = qp(request)
    return report_svc.preview(pid(request), q.get("mode", "technical"), q.get("include_unverified") in ("1", "true"))


@api
def report_create(request, body):
    b = ReportBody.model_validate(body or {})
    return 201, report_svc.generate(pid(request), b.mode, b.format, b.include_unverified)


@api
def report_list(request, body):
    ensure_case(pid(request))
    return report_svc.list_reports(pid(request))


class ApproveBody(BaseModel):
    approved_by: str = Field(min_length=1, max_length=120)


@api
def report_approve(request, body):
    return report_svc.approve(int(pid(request)), ApproveBody.model_validate(body or {}).approved_by)


def report_download(request: Request):
    try:
        path, ctype, name = report_svc.file_for(int(request.path_params["id"]))
    except ApiError as exc:
        return JSONResponse({"error": {"code": exc.code, "message": exc.message}}, status_code=exc.status)
    return FileResponse(path, media_type=ctype, filename=name)


# ----------------------------------------------------------------------------- pages
def _page(name: str):
    def handler(request: Request):
        f = FRONTEND / name
        if not f.is_file():
            return HTMLResponse("<h1>IncidentReplay API is running</h1><p>Frontend files not found.</p>", status_code=200)
        return HTMLResponse(f.read_text(encoding="utf-8"))
    return handler


async def http_error(request: Request, exc: HTTPException):
    if request.url.path.startswith("/api/"):
        code = {404: "not_found", 405: "method_not_allowed"}.get(exc.status_code, "http_error")
        return JSONResponse({"error": {"code": code, "message": exc.detail if isinstance(exc.detail, str) else "request failed"}}, status_code=exc.status_code)
    return HTMLResponse(f"<h1>{exc.status_code}</h1><p>{exc.detail}</p>", status_code=exc.status_code)


def create_app(db_path: str | None = None) -> Starlette:
    load_dotenv()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    db.configure(db_path)
    settings.storage_dir.mkdir(parents=True, exist_ok=True)
    routes = [
        Route(f"{P}/health", health), Route(f"{P}/rules", rules_list), Route(f"{P}/demo/load", demo_load, methods=["POST"]),
        Route(f"{P}/ai/status", ai_status),
        Route(f"{P}/cases", cases_list, methods=["GET"]), Route(f"{P}/cases", cases_create, methods=["POST"]),
        Route(f"{P}/cases/{{id}}", cases_get, methods=["GET"]), Route(f"{P}/cases/{{id}}", cases_patch, methods=["PATCH"]),
        Route(f"{P}/cases/{{id}}", cases_delete, methods=["DELETE"]),
        Route(f"{P}/cases/{{id}}/evidence", evidence_upload, methods=["POST"]), Route(f"{P}/cases/{{id}}/evidence", evidence_list, methods=["GET"]),
        Route(f"{P}/evidence/{{id}}", evidence_get),
        Route(f"{P}/cases/{{id}}/events", events_list), Route(f"{P}/cases/{{id}}/events/stats", events_stats), Route(f"{P}/events/{{id:int}}", events_get),
        Route(f"{P}/cases/{{id}}/detect", detect, methods=["POST"]), Route(f"{P}/cases/{{id}}/findings", findings_list),
        Route(f"{P}/cases/{{id}}/findings/stats", findings_stats),
        Route(f"{P}/findings/{{id:int}}", findings_get, methods=["GET"]), Route(f"{P}/findings/{{id:int}}", findings_patch, methods=["PATCH"]),
        Route(f"{P}/cases/{{id}}/chain", chain_get), Route(f"{P}/cases/{{id}}/iocs", iocs_list), Route(f"{P}/cases/{{id}}/iocs/export", iocs_export),
        Route(f"{P}/cases/{{id}}/ai/preview", ai_preview),
        Route(f"{P}/cases/{{id}}/story/generate", story_generate, methods=["POST"]), Route(f"{P}/cases/{{id}}/story", story_get),
        Route(f"{P}/cases/{{id}}/story/claims", story_claim_patch, methods=["PATCH"]),
        Route(f"{P}/cases/{{id}}/copilot", copilot_ask, methods=["POST"]),
        Route(f"{P}/cases/{{id}}/report/preview", report_preview),
        Route(f"{P}/cases/{{id}}/reports", report_create, methods=["POST"]), Route(f"{P}/cases/{{id}}/reports", report_list, methods=["GET"]),
        Route(f"{P}/reports/{{id:int}}/approve", report_approve, methods=["POST"]), Route(f"{P}/reports/{{id:int}}/download", report_download),
        Route("/", _page("landing.html")), Route("/app", _page("app.html")),
        Mount("/static", StaticFiles(directory=str(FRONTEND / "static"), check_dir=False), name="static"),
    ]
    return Starlette(routes=routes, exception_handlers={HTTPException: http_error},  # type: ignore[dict-item]
                     middleware=[Middleware(CORSMiddleware, allow_origins=["http://localhost:3000", "http://127.0.0.1:3000", "http://localhost:8000", "http://127.0.0.1:8000"],
                                            allow_methods=["*"], allow_headers=["*"])])


app = None  # created lazily by `uvicorn app.api:create_app --factory`
_ = (dumps, loads)
