"""
Asynchronous, job-based scan API (/api/v2).

POST /api/v2/scans validates the upload synchronously (same names,
size and count limits as /api/v1/scan), stores a job and returns 202.
A background worker runs the orchestrator stages and records
progress after each one; clients poll GET /api/v2/scans/{scan_id}
and fetch GET /api/v2/scans/{scan_id}/result when it is completed.

Uploaded file contents are held in memory for the job only; the job
store keeps names, sizes and sha256 digests.

Phase 7:
- POST /api/v2/scans also accepts a JSON body {mode: "investigate",
  packages: [...], as_of?} (backend/services/investigation.py).
- A scan whose time budget cut optional work short finishes as
  "completed_partial"; its result and reports are served like a
  completed scan's.
- GET /api/v2/scans/{id}/report.json and /report.pdf (409 until the scan
  has a result). PDF bytes are cached in the job store per report
  version.
"""

import json
import logging
import re
from dataclasses import dataclass
from typing import Callable, List, Optional

from fastapi import (
    APIRouter,
    Depends,
    File,
    HTTPException,
    Query,
    Request,
    Response,
    UploadFile,
)

from backend.auth import require_active_subscription
from backend.schemas import ErrorResponse
from backend.schemas_v2 import (
    CancelResponse,
    ImpactResponse,
    ScanAccepted,
    ScanHistory,
    ScanResultV2,
    ScanStatus,
)
from backend.reports.pdf_renderer import RENDERER_VERSION, render_pdf
from backend.reports.report_builder import REPORT_VERSION, build_report, report_filename
from backend.services.investigation import MAX_BODY_BYTES, parse_investigation_request
from backend.services.exposure_stage import analyzer_from_adjacency
from ml_engines.blast_radius.impact_paths import MAX_PATHS_LIMIT as MAX_IMPACT_PATHS
from backend.services.job_store import RESULT_STATUSES, TERMINAL_STATUSES
from backend.services.log_utils import log_exception_without_message
from backend.services.scan_inputs import build_scan_input, classify_filename
from backend.services.scan_pipeline import INTERNAL_ERROR_DETAIL, PipelineError


logger = logging.getLogger("supplyguard.api.v2")

router = APIRouter(
    prefix="/api/v2",
    tags=["v2"],
    dependencies=[Depends(require_active_subscription)],
)

SCAN_ID_PATTERN = re.compile(r"^[0-9a-f]{32}$")

ERROR_RESPONSES = {
    400: {"model": ErrorResponse, "description": "Invalid upload"},
    404: {"model": ErrorResponse, "description": "Scan not found"},
    409: {"model": ErrorResponse, "description": "Scan is in the wrong state"},
    413: {"model": ErrorResponse, "description": "Upload too large"},
}


@dataclass
class V2Services:
    """
    What the router needs; backend.main builds one and stores it in
    app.state.v2.
    """

    store: object
    runner: object
    orchestrator: object
    settings_provider: Callable
    # Phase 10: backend.security.RateLimiter for POST /scans (None = off).
    rate_limiter: object = None

    def shutdown(self):

        self.runner.shutdown(wait=False)
        self.store.close()


def get_services(request):

    return request.app.state.v2


def scan_links(scan_id):

    base = f"/api/v2/scans/{scan_id}"

    return {
        "self": base,
        "result": f"{base}/result",
        "cancel": f"{base}/cancel",
        "report_json": f"{base}/report.json",
        "report_pdf": f"{base}/report.pdf",
    }


def get_record_or_404(services, scan_id, owner_id=None):

    record = (
        services.store.get(scan_id, owner_id=owner_id)
        if SCAN_ID_PATTERN.match(scan_id)
        else None
    )

    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found.")

    return record


def read_uploads(uploads, max_upload_bytes):
    """
    Check each name before reading it, then read at most one byte
    past the remaining total budget per file.
    """

    remaining = max_upload_bytes
    files = []

    for upload in uploads:

        classify_filename(upload.filename)

        content = upload.file.read(max(remaining, 0) + 1)
        remaining -= len(content)
        files.append((upload.filename, content))

        if remaining < 0:
            # build_scan_input reports the 413 with the right wording.
            break

    return files


async def investigation_body(request: Request):
    """
    The raw JSON body of an investigation request (None for multipart
    uploads), read up to one byte past MAX_BODY_BYTES.
    """

    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()

    if content_type != "application/json":
        return None

    declared = request.headers.get("content-length")

    if declared is not None and declared.isdigit() and int(declared) > MAX_BODY_BYTES:
        return b"\0" * (MAX_BODY_BYTES + 1)

    chunks, total = [], 0

    async for chunk in request.stream():
        chunks.append(chunk)
        total += len(chunk)

        if total > MAX_BODY_BYTES:
            break

    return b"".join(chunks)


def make_job(services, scan_id, scan_input):

    def job(cancel_event):

        try:
            return services.orchestrator.run(scan_id, scan_input, cancel_event)
        except Exception as exc:
            log_exception_without_message(logger, "Scan job crashed", exc)
            services.store.fail(scan_id, INTERNAL_ERROR_DETAIL)
            return "failed"

    return job


# Plain def: FastAPI runs it in the threadpool (file reads block).
@router.post(
    "/scans",
    status_code=202,
    response_model=ScanAccepted,
    responses=ERROR_RESPONSES,
)
def create_scan(
    request: Request,
    files: Optional[List[UploadFile]] = File(None),
    file: Optional[UploadFile] = File(None),
    json_body: Optional[bytes] = Depends(investigation_body),
):
    """
    Upload 1-5 dependency files in the "files" field (or one in the
    legacy "file" field) and start a scan, or send JSON {"mode":
    "investigate", "packages": [{name, version, baseline_version?,
    ecosystem?}] (at most 25), "as_of"?: "YYYY-MM-DD"} to investigate
    named packages.
    """

    services = get_services(request)
    settings = services.settings_provider()

    if services.rate_limiter is not None:
        client = request.client.host if request.client else "unknown"
        allowed, retry_after = services.rate_limiter.check(client)

        if not allowed:
            raise HTTPException(
                status_code=429,
                detail=(
                    "Too many scans submitted. At most "
                    f"{services.rate_limiter.limit} scans per minute are accepted; "
                    f"try again in {retry_after} seconds."
                ),
                headers={"Retry-After": str(retry_after)},
            )

    uploads = list(files or [])

    if file is not None:
        uploads.insert(0, file)

    try:
        if json_body is not None and not uploads:
            scan_input = parse_investigation_request(json_body)
        elif len(uploads) > 5:
            # Checked again by build_scan_input; fail before reading.
            build_scan_input([(upload.filename, b"") for upload in uploads], 0)

        if json_body is None or uploads:
            scan_input = build_scan_input(
                read_uploads(uploads, settings.max_upload_bytes),
                settings.max_upload_bytes,
            )

    except PipelineError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None

    record = services.store.create(
        input_kind=scan_input.kind,
        input_name=scan_input.name,
        input_sha256=scan_input.sha256,
        input_size=scan_input.size,
        stage_names=services.orchestrator.stage_names(scan_input),
        inputs=scan_input.records(),
        owner_id=getattr(request.state, "supplyguard_user_id", None),
    )

    scan_id = record["scan_id"]

    services.runner.submit(scan_id, make_job(services, scan_id, scan_input))
    services.store.prune(settings.job_retention)

    logger.info(
        "Scan job %s queued: %s, %d files, %d bytes",
        scan_id,
        scan_input.kind,
        len(scan_input.files),
        scan_input.size,
    )

    return {
        "scan_id": scan_id,
        "status": record["status"],
        "links": scan_links(scan_id),
    }


@router.get("/scans", response_model=ScanHistory)
def list_scans(
    request: Request,
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0),
):
    """
    Scan history, newest first, without stages or results.
    """

    records, total = get_services(request).store.list(
        limit,
        offset,
        owner_id=getattr(request.state, "supplyguard_user_id", None),
    )

    items = []

    for record in records:

        stages = record.pop("stages")
        record.pop("inputs")

        items.append({
            **record,
            "stages_completed": sum(
                1 for stage in stages if stage["status"] == "completed"
            ),
            "stages_total": len(stages),
            "links": scan_links(record["scan_id"]),
        })

    return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.get(
    "/scans/{scan_id}",
    response_model=ScanStatus,
    responses={404: ERROR_RESPONSES[404]},
)
def get_scan(request: Request, scan_id: str):
    """
    Status and per-stage progress.
    """

    record = get_record_or_404(
        get_services(request),
        scan_id,
        owner_id=getattr(request.state, "supplyguard_user_id", None),
    )

    return {**record, "links": scan_links(scan_id)}


@router.get(
    "/scans/{scan_id}/result",
    response_model=ScanResultV2,
    responses={404: ERROR_RESPONSES[404], 409: ERROR_RESPONSES[409]},
)
def get_scan_result(request: Request, scan_id: str):

    return completed_result(
        get_services(request),
        scan_id,
        owner_id=getattr(request.state, "supplyguard_user_id", None),
    )


def completed_result(services, scan_id, owner_id=None):
    """
    The stored result of a completed (or completed_partial) scan; 404 /
    409 otherwise.
    """

    record = get_record_or_404(
        services,
        scan_id,
        owner_id=owner_id,
    )

    if record["status"] not in RESULT_STATUSES:
        raise HTTPException(
            status_code=409,
            detail=f"Scan is not completed (status: {record['status']}).",
        )

    result = services.store.get_result(scan_id)

    if result is None:
        raise HTTPException(status_code=404, detail="Scan not found.")

    return result


def report_or_500(result):

    try:
        return build_report(result)
    except Exception as exc:
        log_exception_without_message(logger, "Report generation failed", exc)
        raise HTTPException(status_code=500, detail=INTERNAL_ERROR_DETAIL) from None


@router.get(
    "/scans/{scan_id}/report.json",
    responses={404: ERROR_RESPONSES[404], 409: ERROR_RESPONSES[409]},
)
def get_report_json(request: Request, scan_id: str):
    """
    The structured "supplyguard-report/1.0" report of a completed scan.
    """

    report = report_or_500(completed_result(
        get_services(request),
        scan_id,
        owner_id=getattr(request.state, "supplyguard_user_id", None),
    ))

    return Response(
        content=json.dumps(report, ensure_ascii=False, allow_nan=False).encode("utf-8"),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{report_filename(report, "json")}"'},
    )


@router.get(
    "/scans/{scan_id}/report.pdf",
    responses={
        200: {"content": {"application/pdf": {}}, "description": "PDF report"},
        404: ERROR_RESPONSES[404],
        409: ERROR_RESPONSES[409],
    },
)
def get_report_pdf(request: Request, scan_id: str):
    """
    The PDF rendering of the report, cached per report version.
    """

    services = get_services(request)
    result = completed_result(
        services,
        scan_id,
        owner_id=getattr(request.state, "supplyguard_user_id", None),
    )
    report = report_or_500(result)
    version = f"{REPORT_VERSION}+{RENDERER_VERSION}"
    content = services.store.get_report(scan_id, "pdf", version)

    if content is None:
        try:
            content = render_pdf(report)
        except Exception as exc:
            log_exception_without_message(logger, "PDF rendering failed", exc)
            raise HTTPException(status_code=500, detail=INTERNAL_ERROR_DETAIL) from None

        services.store.put_report(scan_id, "pdf", version, content)

    return Response(
        content=content,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{report_filename(report, "pdf")}"'},
    )


MAX_NODE_ID_LENGTH = 600

NODE_NOT_FOUND = "Node not found in this scan's dependency graph."


@router.get(
    "/scans/{scan_id}/impact/{node_id:path}",
    response_model=ImpactResponse,
    responses={404: ERROR_RESPONSES[404], 409: ERROR_RESPONSES[409]},
)
def get_impact(
    request: Request,
    scan_id: str,
    node_id: str,
    k: int = Query(5, ge=1, le=MAX_IMPACT_PATHS, description="maximum number of root paths"),
):
    """
    ImpactReport for one node of a completed scan, computed on demand
    from the graph stored with the result (no re-upload). node_id is
    the namespaced id ("npm::node_modules/express", "pypi::requests"),
    URL-encoded. It is only ever looked up in the stored graph: never
    used to build a path, never logged.
    """

    services = get_services(request)
    record = get_record_or_404(
        services,
        scan_id,
        owner_id=getattr(request.state, "supplyguard_user_id", None),
    )

    if record["status"] not in RESULT_STATUSES:
        raise HTTPException(
            status_code=409,
            detail=f"Scan is not completed (status: {record['status']}).",
        )

    ecosystem, separator, raw_id = node_id.partition("::")

    if len(node_id) > MAX_NODE_ID_LENGTH or not separator or ecosystem not in ("npm", "pypi") or not raw_id:
        raise HTTPException(status_code=404, detail=NODE_NOT_FOUND)

    result = services.store.get_result(scan_id) or {}
    adjacency = ((result.get("graph") or {}).get("adjacency") or {}).get(ecosystem)

    if adjacency is None:
        raise HTTPException(status_code=404, detail=NODE_NOT_FOUND)

    if not adjacency["graph_available"]:
        raise HTTPException(
            status_code=409,
            detail="Exposure is unavailable for this ecosystem: the input format has no dependency graph.",
        )

    analyzer = analyzer_from_adjacency(adjacency, max_paths=k)

    if raw_id not in analyzer.graph:
        raise HTTPException(status_code=404, detail=NODE_NOT_FOUND)

    try:
        report = analyzer.impact_for(raw_id, max_paths=k).to_dict()
    except Exception as exc:
        log_exception_without_message(logger, "Impact analysis failed", exc)
        raise HTTPException(status_code=500, detail=INTERNAL_ERROR_DETAIL) from None

    return {**report, "id": node_id, "ecosystem": ecosystem}


@router.delete(
    "/scans/{scan_id}",
    status_code=204,
    responses={404: ERROR_RESPONSES[404], 409: ERROR_RESPONSES[409]},
)
def delete_scan(request: Request, scan_id: str):

    services = get_services(request)
    record = get_record_or_404(
        services,
        scan_id,
        owner_id=getattr(request.state, "supplyguard_user_id", None),
    )

    if record["status"] not in TERMINAL_STATUSES:
        raise HTTPException(
            status_code=409,
            detail="Cancel the scan before deleting it.",
        )

    services.store.delete(
        scan_id,
        owner_id=getattr(request.state, "supplyguard_user_id", None),
    )

    return Response(status_code=204)


@router.post(
    "/scans/{scan_id}/cancel",
    status_code=202,
    response_model=CancelResponse,
    responses={404: ERROR_RESPONSES[404], 409: ERROR_RESPONSES[409]},
)
def cancel_scan(request: Request, scan_id: str):
    """
    Cancel a queued scan immediately, or ask a running one to stop
    at the next stage boundary.
    """

    services = get_services(request)
    owner_id = getattr(request.state, "supplyguard_user_id", None)
    record = get_record_or_404(services, scan_id, owner_id=owner_id)

    if record["status"] in TERMINAL_STATUSES:
        raise HTTPException(
            status_code=409,
            detail=f"Scan has already finished (status: {record['status']}).",
        )

    outcome = services.runner.cancel(scan_id)

    if outcome != "requested":
        # Never started (or unknown to this process): it will not run.
        services.store.cancel(scan_id)

    status = services.store.get(scan_id, owner_id=owner_id)["status"]

    logger.info("Scan job %s cancel requested", scan_id)

    return {"scan_id": scan_id, "status": status, "cancel_requested": True}
