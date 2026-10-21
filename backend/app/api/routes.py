"""FastAPI API routes for AI Testing Agent."""
from typing import Optional
from fastapi import APIRouter, File, Form, HTTPException, UploadFile, status
from backend.app.config import settings
from backend.app.models.diagnosis import DiagnosisRequest, DiagnosisResponse
from backend.app.models.summary import AnalysisReport
from backend.app.services.analyzer_coordinator import AnalysisCoordinator
from backend.app.services.archive_validator import (
    ArchiveBombError,
    ArchiveSecurityError,
    FileLimitExceededError,
    InvalidArchiveError,
    PathTraversalError,
)
from backend.app.services.diagnosis.factory import get_diagnosis_provider
from backend.app.services.ruff_analyzer import RuffAnalyzer

router = APIRouter(prefix="/api")
coordinator = AnalysisCoordinator()
ruff_checker = RuffAnalyzer()


@router.get("/health")
async def health_check():
    """Health check and capability detection endpoint."""
    diag_provider = get_diagnosis_provider()

    ollama_info = {
        "reachable": False,
        "model_available": False,
        "endpoint": settings.OLLAMA_BASE_URL,
        "model": settings.OLLAMA_MODEL,
        "message": "Ollama provider not active"
    }
    if settings.LLM_PROVIDER == "ollama":
        from backend.app.services.diagnosis.ollama_provider import OllamaDiagnosisProvider
        ollama_prov = OllamaDiagnosisProvider()
        reachable, model_avail, msg = await ollama_prov.check_availability()
        ollama_info["reachable"] = reachable
        ollama_info["model_available"] = model_avail
        ollama_info["message"] = msg

    return {
        "status": "healthy",
        "app_name": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "ruff": {
            "available": ruff_checker.is_available(),
            "version": ruff_checker.get_version(),
        },
        "browser_worker": coordinator.browser_worker.get_status_info(),
        "ollama": ollama_info,
        "diagnosis_provider": {
            "name": diag_provider.name,
            "is_llm_powered": diag_provider.is_llm_powered,
            "configured_llm": settings.LLM_PROVIDER,
        }
    }


@router.get("/config")
async def get_config():
    """Returns runtime configuration and limits for client information."""
    diag_provider = get_diagnosis_provider()

    ollama_reachable = False
    ollama_model_available = False
    if settings.LLM_PROVIDER == "ollama":
        from backend.app.services.diagnosis.ollama_provider import OllamaDiagnosisProvider
        ollama_prov = OllamaDiagnosisProvider()
        ollama_reachable, ollama_model_available, _ = await ollama_prov.check_availability()

    llm_available = bool(
        (settings.LLM_PROVIDER == "ollama" and ollama_reachable and ollama_model_available)
        or settings.LLM_PROVIDER == "mock"
        or (settings.LLM_PROVIDER == "openai" and bool(settings.LLM_API_KEY))
    )
    return {
        "max_upload_size_bytes": settings.MAX_UPLOAD_SIZE_BYTES,
        "max_extracted_size_bytes": settings.MAX_EXTRACTED_SIZE_BYTES,
        "max_file_count": settings.MAX_FILE_COUNT,
        "max_single_file_size_bytes": settings.MAX_SINGLE_FILE_SIZE_BYTES,
        "supported_extensions": [
            ".py", ".pyi", ".html", ".htm", ".jinja", ".css", ".scss",
            ".js", ".jsx", ".ts", ".tsx", ".json", ".yaml", ".yml", ".toml"
        ],
        "is_llm_powered": diag_provider.is_llm_powered,
        "llm_provider_configured": settings.LLM_PROVIDER,
        "llm_available": llm_available,
        "browser_worker_status": coordinator.browser_worker.get_status_info()["status"],
        "browser_worker_available": coordinator.browser_worker.get_status_info()["available"],
        "browser_worker_simulation_allowed": settings.ALLOW_BROWSER_WORKER_SIMULATION,
        "ollama_endpoint": settings.OLLAMA_BASE_URL,
        "ollama_model": settings.OLLAMA_MODEL,
        "ollama_reachable": ollama_reachable,
        "ollama_model_available": ollama_model_available,
    }


UPLOAD_CHUNK_SIZE = 64 * 1024  # 64 KB bounded consumption buffer


@router.post("/analyze", response_model=AnalysisReport)
async def analyze_project(
    file: UploadFile = File(...),
    error_description: Optional[str] = Form(None),
    stack_trace: Optional[str] = Form(None),
    external_llm_consent: Optional[bool] = Form(False),
    simulate_browser_worker: Optional[bool] = Form(False)
):
    """
    Accepts a ZIP file upload, safely extracts and analyzes Python files
    using AST and Ruff, and returns a project summary with precise findings.
    Uploads are consumed in bounded chunks up to MAX_UPLOAD_SIZE_BYTES.
    """
    if not file.filename or not file.filename.lower().endswith(".zip"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="File must be a .zip archive."
        )

    file_chunks = []
    total_bytes = 0

    try:
        try:
            while True:
                chunk = await file.read(UPLOAD_CHUNK_SIZE)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > settings.MAX_UPLOAD_SIZE_BYTES:
                    file_chunks.clear()
                    raise HTTPException(
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        detail=(
                            f"Upload size exceeds maximum allowed limit of "
                            f"{settings.MAX_UPLOAD_SIZE_BYTES} bytes."
                        )
                    )
                file_chunks.append(chunk)

            file_bytes = b"".join(file_chunks)
            file_chunks.clear()
        except HTTPException:
            raise
        except Exception as e:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Failed to read uploaded file: {type(e).__name__}"
            )

        try:
            report = await coordinator.analyze_zip(
                file_bytes=file_bytes,
                archive_name=file.filename,
                error_description=error_description,
                stack_trace=stack_trace,
                external_llm_consent=bool(external_llm_consent),
                simulate_browser_worker=bool(simulate_browser_worker)
            )
            return report

        except PathTraversalError as e:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Security violation (Path Traversal): {str(e)}"
            )
        except ArchiveBombError as e:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Security violation (Archive Bomb / Size Limit): {str(e)}"
            )
        except FileLimitExceededError as e:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Limit exceeded: {str(e)}"
            )
        except InvalidArchiveError as e:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid archive: {str(e)}"
            )
        except HTTPException:
            raise
        except Exception:
            # Retain server diagnostics without exposing local filesystem paths or stack traces
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="An internal error occurred during project analysis."
            )
    finally:
        file_chunks.clear()
        await file.close()
