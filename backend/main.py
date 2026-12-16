import contextvars
import logging
import os
import sys
import time
import uuid
from contextlib import asynccontextmanager
from dataclasses import replace
from pathlib import Path

# ============================================================
# PROJECT PATH CONFIGURATION
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.security import (  # noqa: E402
    ControlCharacterFilter,
    RateLimiter,
    SecurityHeadersMiddleware,
)
from fastapi import Depends
from backend.services.log_utils import (
    log_exception_without_message as log_exception,
)
from backend.auth import require_active_subscription


# ============================================================
# LOGGING CONFIGURATION
# ============================================================
#
# All SupplyGuard loggers live under "supplyguard" and are
# configured once here. Level: SUPPLYGUARD_LOG_LEVEL (default INFO).
#
# Logs must never contain lockfile contents: log sizes, counts,
# durations and exception types only, never uploaded bytes,
# package data, or exception messages raised while handling them.
# ============================================================

LOG_FORMAT = (
    "%(asctime)s %(levelname)s %(name)s "
    "[scan=%(scan_id)s] %(message)s"
)

# Set for the duration of each /api/v1/scan request and each
# /api/v2 job (in its worker thread).
current_scan_id = contextvars.ContextVar(
    "current_scan_id",
    default="-",
)


class ScanIdFilter(logging.Filter):
    """
    Add the current request's scan ID to every log record.
    """

    def filter(self, record):
        record.scan_id = current_scan_id.get()
        return True


def get_log_level():

    value = os.environ.get(
        "SUPPLYGUARD_LOG_LEVEL",
        "INFO",
    ).strip().upper() or "INFO"

    level = logging.getLevelName(value)

    if not isinstance(level, int):
        raise RuntimeError(
            "SUPPLYGUARD_LOG_LEVEL must be one of DEBUG, INFO, "
            f"WARNING, ERROR, CRITICAL, got {value!r}."
        )

    return level


def configure_logging():
    """
    Attach one stderr handler to the "supplyguard" logger.
    Safe to call more than once (e.g. under uvicorn --reload).
    """

    supplyguard_logger = logging.getLogger("supplyguard")
    supplyguard_logger.setLevel(get_log_level())

    if not any(
        getattr(handler, "_supplyguard", False)
        for handler in supplyguard_logger.handlers
    ):
        handler = logging.StreamHandler()
        handler._supplyguard = True
        handler.setFormatter(logging.Formatter(LOG_FORMAT))
        handler.addFilter(ScanIdFilter())
        handler.addFilter(ControlCharacterFilter())
        supplyguard_logger.addHandler(handler)

    # Don't duplicate records into the root logger's handlers.
    supplyguard_logger.propagate = False


def log_exception_without_message(message, exc):
    """
    Log an exception's type and stack frames, but not its message,
    which may echo lockfile values.
    """

    log_exception(logger, message, exc)


configure_logging()

logger = logging.getLogger("supplyguard.api")


# ============================================================
# FASTAPI IMPORTS
# ============================================================

from fastapi import (
    FastAPI,
    UploadFile,
    File,
    HTTPException,
)

from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware


from backend.schemas import (
    ErrorResponse,
    ScanResponse,
)

from backend import api_v2

from backend.config import (
    DEFAULT_CORS_ORIGINS,
    ensure_directory,
    format_byte_size,
    get_cors_origins,
    get_positive_int_env,
    load_settings,
)


# ============================================================
# SUPPLYGUARD - SCAN PIPELINE AND JOB SERVICES
# ============================================================

from backend.services.scan_pipeline import (
    MAX_UNRESOLVED_DEPENDENCIES,
    PipelineError,
    aggregation_stage,
    blast_stage,
    build_v1_response,
    check_upload_size,
    enrichment_stage,
    graph_stage,
    parse_stage,
    serialize_graph_stage,
    typosquat_stage,
    validate_filename,
)

from backend.services.behavioral_stage import PER_PACKAGE_TIMEOUT_SECONDS

from backend.services.job_runner import JobRunner

from backend.services.job_store import JobStore

from backend.services.orchestrator import (
    EngineServices,
    ScanOrchestrator,
)


# ============================================================
# SUPPLYGUARD - BLAST RADIUS MODULES
# ============================================================

from ml_engines.blast_radius.graph_utils import (
    create_dependency_graph,
)


# ============================================================
# SUPPLYGUARD - TYPOSQUAT MODULE
# ============================================================

from ml_engines.typosquat.detector import (
    TyposquatDetector
)


# ============================================================
# SUPPLYGUARD - RISK AGGREGATION MODULE
# ============================================================

from ml_engines.risk_aggregation.risk_aggregator import (
    RiskAggregator
)


# ============================================================
# SUPPLYGUARD - PACKAGE ACQUISITION (Phase 2)
# ============================================================

from ml_engines.package_acquisition.acquisition_service import (
    AcquisitionService
)

from ml_engines.package_acquisition.cache import (
    AcquisitionCache
)


# ============================================================
# SUPPLYGUARD - BEHAVIORAL ENGINE (Phase 3)
# ============================================================

from ml_engines.behavioral.behavioral_engine import (
    BehavioralEngine,
    engine_available as behavioral_engine_available,
)


# ============================================================
# SUPPLYGUARD - MAINTAINER ENGINE (Phase 4)
# ============================================================

from ml_engines.maintainer.maintainer_engine import (
    MaintainerEngine
)

from ml_engines.risk_aggregation.unified_risk import (
    check_configuration as check_unified_configuration
)


# ============================================================
# ENVIRONMENT CONFIGURATION
# ============================================================
#
# backend/config.py reads every SUPPLYGUARD_* variable. The names
# below (get_cors_origins, get_positive_int_env, format_byte_size,
# DEFAULT_CORS_ORIGINS, CORS_ORIGINS, MAX_UPLOAD_BYTES, MAX_PACKAGES)
# are kept for backward compatibility. Tests monkeypatch the two
# limits, so both scan APIs read them per request.
# ============================================================

settings = load_settings()

CORS_ORIGINS = list(settings.cors_origins)

# Uploads larger than this are rejected with HTTP 413 (default 10 MB).
MAX_UPLOAD_BYTES = settings.max_upload_bytes

# Lockfiles with more installed packages are rejected with HTTP 400.
MAX_PACKAGES = settings.max_packages


def current_settings():
    """
    settings with the current MAX_UPLOAD_BYTES / MAX_PACKAGES.
    """

    return replace(
        settings,
        max_upload_bytes=MAX_UPLOAD_BYTES,
        max_packages=MAX_PACKAGES,
    )


# ============================================================
# FASTAPI APPLICATION
# ============================================================

@asynccontextmanager
async def lifespan(application):

    yield

    shutdown_v2_services()


app = FastAPI(
    title="SupplyGuard API",
    description="Software Supply Chain Security Platform",
    version="1.0.0",
    lifespan=lifespan,
)


# ============================================================
# CORS CONFIGURATION
# ============================================================

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["*"],
)

# Phase 10: compress JSON results (>= 1 KB) and add security headers
# (added last, so it is the outermost middleware and covers every
# response, including CORS preflights and errors).
app.add_middleware(GZipMiddleware, minimum_size=1000)
app.add_middleware(SecurityHeadersMiddleware)


# ============================================================
# TYPOSQUAT DETECTOR
# ============================================================

try:

    logger.info("Initializing AI Typosquat Engine")

    # The API only accepts package-lock.json, so compare against
    # npm reference names only.
    typosquat_detector = TyposquatDetector(ecosystem="npm")

    logger.info("AI Typosquat Engine initialized successfully.")

except Exception as exc:

    logger.error(
        "Typosquat Engine initialization failed: %r",
        exc,
    )

    typosquat_detector = None


# Phase 5: the PyPI detector for /api/v2 shares the npm detector's
# loaded model and reference matrix (sibling), so the model is loaded
# once. /api/v1/scan only uses the npm detector.
typosquat_detector_pypi = None

if typosquat_detector is not None:

    try:
        typosquat_detector_pypi = typosquat_detector.sibling("pypi")
    except Exception as exc:
        logger.error(
            "PyPI typosquat detector initialization failed: %s",
            type(exc).__name__,
        )


# ============================================================
# RISK AGGREGATION ENGINE
# ============================================================

try:

    logger.info("Initializing Risk Aggregation Engine")

    risk_aggregator = RiskAggregator()

    logger.info(
        "Risk Aggregation Engine initialized successfully."
    )

except Exception as exc:

    logger.error(
        "Risk Aggregation Engine initialization failed: %r",
        exc,
    )

    risk_aggregator = None


# ============================================================
# PACKAGE ACQUISITION
# ============================================================

def acquisition_factory(job_settings):
    """
    One AcquisitionService per scan (tests replace this function).
    """

    return AcquisitionService(job_settings)


def check_acquisition_cache(cache_settings):
    """
    True if the acquisition cache can be opened.
    """

    try:
        ensure_directory(cache_settings.cache_dir, cache_settings.cache_dir)
        AcquisitionCache(cache_settings.cache_dir).close()
    except Exception as exc:
        logger.error(
            "Package acquisition cache unavailable: %s",
            type(exc).__name__,
        )
        return False

    return True


acquisition_available = check_acquisition_cache(settings)


# ============================================================
# BEHAVIORAL ENGINE
# ============================================================

def check_behavioral_engine():
    """
    True if tree-sitter and its grammars load.
    """

    try:
        return behavioral_engine_available()
    except Exception as exc:
        logger.error(
            "Behavioral engine unavailable: %s",
            type(exc).__name__,
        )
        return False


behavioral_available = check_behavioral_engine()


def behavioral_factory(job_settings):
    """
    One BehavioralEngine per scan, using the acquisition cache's
    analysis table (tests replace this function).
    """

    if not behavioral_available:
        raise RuntimeError("tree-sitter is not available")

    return BehavioralEngine(
        cache=AcquisitionCache(job_settings.cache_dir),
        timeout_seconds=PER_PACKAGE_TIMEOUT_SECONDS,
    )


# ============================================================
# MAINTAINER ENGINE
# ============================================================

def maintainer_factory(job_settings):
    """
    One MaintainerEngine per scan, using the acquisition cache's
    analysis table (tests replace this function).
    """

    return MaintainerEngine(cache=AcquisitionCache(job_settings.cache_dir))


# ============================================================
# UNIFIED RISK ENGINE (Phase 7)
# ============================================================

# None, or a clear message naming the invalid key of
# unified_weights.json / unified_actions.json. Scans still run (the
# unified stage is then "unavailable"); the health check reports it.
unified_config_error = check_unified_configuration()

if unified_config_error is not None:
    logger.error("%s", unified_config_error)


# ============================================================
# /api/v2 JOB SERVICES
# ============================================================

def build_v2_services(job_settings):
    """
    Job store (sqlite under job_settings.data_dir), runner and
    orchestrator. Engines are looked up on this module at run time,
    so replacing typosquat_detector / risk_aggregator /
    create_dependency_graph (as tests do) affects v2 scans too.
    """

    data_dir = ensure_directory(job_settings.data_dir, job_settings.data_dir)
    ensure_directory(job_settings.cache_dir, job_settings.cache_dir)

    store = JobStore(job_settings.database_path, data_dir=data_dir)

    # Jobs left queued/running by a previous process never finish.
    store.recover_interrupted()

    orchestrator = ScanOrchestrator(
        store=store,
        settings_provider=current_settings,
        services=EngineServices(
            typosquat_detector=lambda: typosquat_detector,
            typosquat_detector_pypi=lambda: typosquat_detector_pypi,
            risk_aggregator=lambda: risk_aggregator,
            build_npm_graph=lambda dependencies: create_dependency_graph(
                dependencies
            ),
            acquisition_factory=lambda job_settings: acquisition_factory(
                job_settings
            ),
            behavioral_factory=lambda job_settings: behavioral_factory(
                job_settings
            ),
            maintainer_factory=lambda job_settings: maintainer_factory(
                job_settings
            ),
        ),
    )

    return api_v2.V2Services(
        store=store,
        runner=JobRunner(
            job_settings.scan_workers,
            scan_id_var=current_scan_id,
        ),
        orchestrator=orchestrator,
        settings_provider=current_settings,
        rate_limiter=RateLimiter(job_settings.scan_rate_limit_per_minute),
    )


def shutdown_v2_services():

    services = getattr(app.state, "v2", None)

    if services is not None:
        services.shutdown()
        app.state.v2 = None


app.state.v2 = build_v2_services(settings)

app.include_router(api_v2.router)


# ============================================================
# ROOT ENDPOINT
# ============================================================

@app.get("/")
def root():

    return {
        "status": "online",
        "service": "SupplyGuard API",
        "version": "1.0.0",
    }


# ============================================================
# HEALTH CHECK
# ============================================================

@app.get("/api/v1/health")
def health_check():

    return {

        # Phase 7: "degraded" when the unified risk configuration is
        # invalid (unified_risk_detail says why).
        "status": "healthy" if unified_config_error is None else "degraded",

        "unified_risk_detail": unified_config_error,

        "service": "SupplyGuard",

        "engines": {

            "typosquat": (
                "ready"
                if typosquat_detector is not None
                else "unavailable"
            ),

            # Phase 5 (additive): per-ecosystem typosquat detectors.
            "typosquat_npm": (
                "ready"
                if typosquat_detector is not None
                else "unavailable"
            ),

            "typosquat_pypi": (
                "ready"
                if typosquat_detector_pypi is not None
                else "unavailable"
            ),

            "blast_radius": "ready",

            "dependency_graph": "ready",

            "risk_aggregation": (
                "ready"
                if risk_aggregator is not None
                else "unavailable"
            ),

            # Phase 3: "unavailable" if tree-sitter fails to load.
            "behavioral": (
                "ready"
                if behavioral_available
                else "unavailable"
            ),

            # Phase 4: registry metadata only; "offline" = cache only.
            "maintainer": (
                "offline"
                if settings.offline
                else "ready"
                if acquisition_available
                else "unavailable"
            ),

            # Phase 7: unified-v3 weights / actions configuration.
            "unified_risk": (
                "ready"
                if unified_config_error is None
                else "unavailable"
            ),

            # "offline": SUPPLYGUARD_OFFLINE=1, cache only.
            "package_acquisition": (
                "offline"
                if settings.offline
                else "ready"
                if acquisition_available
                else "unavailable"
            ),

        },

    }


# ============================================================
# SECURITY SCAN ENDPOINT
# ============================================================

# Plain def (not async): FastAPI runs it in the threadpool, so the
# CPU-bound pipeline doesn't block /api/v1/health or other requests.
@app.post(
    "/api/v1/scan",
    response_model=ScanResponse,
    dependencies=[Depends(require_active_subscription)],
    responses={
        400: {"model": ErrorResponse, "description": "Invalid lockfile"},
        413: {"model": ErrorResponse, "description": "Upload too large"},
        500: {"model": ErrorResponse, "description": "Analysis failed"},
        503: {"model": ErrorResponse, "description": "Engine unavailable"},
    },
)
def scan_dependency_file(
    file: UploadFile = File(...)
):

    """
    Assign a scan ID for log correlation, then run the scan.
    """

    scan_id = uuid.uuid4().hex[:12]

    scan_id_token = current_scan_id.set(
        scan_id
    )

    started_at = time.perf_counter()

    logger.info("Scan started")

    try:

        response = run_scan(file)

    except HTTPException as exc:

        log_level = (
            logging.ERROR
            if exc.status_code >= 500
            else logging.WARNING
        )

        logger.log(
            log_level,
            "Scan failed with HTTP %d after %.2fs",
            exc.status_code,
            time.perf_counter() - started_at,
        )

        raise

    else:

        logger.info(
            "Scan completed in %.2fs",
            time.perf_counter() - started_at,
        )

        return response

    finally:

        current_scan_id.reset(
            scan_id_token
        )


def run_scan(file):

    """
    SupplyGuard dependency security scan pipeline, composed from the
    stages in backend/services/scan_pipeline.py (shared with the
    /api/v2 orchestrator):

        1. File validation
        2. package-lock.json parsing
        3. Dependency graph creation
        4. Blast Radius analysis
        5. Package metadata enrichment
        6. AI Typosquat detection
        7. Risk aggregation
        8. Complete graph serialization
        9. Final structured security response

    PipelineError becomes an HTTPException with the same status code
    and detail.
    """

    try:

        uploaded_filename = validate_filename(
            file.filename
        )

        # Read at most one byte past the limit so oversized uploads
        # are detected without loading the whole file into memory.
        file_content = file.file.read(
            MAX_UPLOAD_BYTES + 1
        )

        check_upload_size(
            file_content,
            MAX_UPLOAD_BYTES,
        )

        logger.info(
            "Received upload: %d bytes",
            len(file_content),
        )

        parsed_result = parse_stage(
            file_content,
            MAX_PACKAGES,
        )

        logger.info(
            "Parsed lockfile: %d installed packages",
            len(parsed_result["dependencies"]),
        )

        graph_output = graph_stage(
            parsed_result,
            build_graph=create_dependency_graph,
        )

        blast = blast_stage(
            graph_output["graph"]
        )

        enrichment = enrichment_stage(
            parsed_result,
            graph_output["summary"],
            blast["blast_results"],
        )

        typosquat = typosquat_stage(
            typosquat_detector,
            enrichment["typosquat_package_names"],
        )

        aggregation = aggregation_stage(
            risk_aggregator,
            blast["blast_results"],
            blast["impact_results"],
            typosquat["suspicious"],
        )

        serialized = serialize_graph_stage(
            graph_output["graph"],
            enrichment["package_metadata"],
            blast["blast_results"],
            blast["impact_results"],
            enrichment["total_packages"],
        )

        return build_v1_response(
            {
                "filename": uploaded_filename,
                "size": len(file_content),
            },
            graph_output["summary"],
            enrichment,
            blast,
            typosquat,
            aggregation,
            serialized,
        )

    # ========================================================
    # HANDLE PIPELINE ERRORS (validation, parsing, engines)
    # ========================================================

    except PipelineError as exc:

        raise HTTPException(
            status_code=exc.status_code,
            detail=exc.detail
        ) from None

    # ========================================================
    # HANDLE OTHER INVALID INPUT
    # ========================================================

    except ValueError as exc:

        # The message goes back to the uploader only; it can echo
        # lockfile values, so it is not logged.
        raise HTTPException(
            status_code=400,
            detail=str(exc)
        )

    # ========================================================
    # HANDLE UNEXPECTED ERRORS
    # ========================================================

    except Exception as exc:

        log_exception_without_message(
            "Unexpected scan error",
            exc,
        )

        raise HTTPException(
            status_code=500,
            detail=(
                "An internal error occurred while "
                "analyzing the dependency file."
            )
        )


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("backend.main:app", host="127.0.0.1", port=8000, reload=True)
