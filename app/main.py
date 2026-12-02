import shutil
import tempfile
import uuid
from pathlib import Path
from typing import Annotated

from celery.result import AsyncResult
from fastapi import (
    Depends,
    FastAPI,
    File,
    Form,
    HTTPException,
    Request,
    UploadFile,
)
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError
from sqlalchemy.orm import Session

from app import run_grype, run_syft
from app.api.history import router as history_router
from app.api.scans import create_and_enqueue_scan, create_scan, get_session
from app.api.scans import router as scans_router
from app.pipeline.ingest.url import (
    InvalidRepoUrl,
    validate_and_normalize_github_url,
)
from app.schemas import ScanContext
from app.schemas.repo_scan import RepoScanCreate
from app.services.build_detect import detect_build
from app.services.build_runner import BuildLimits
from app.services.clone import CloneError, clone_repo
from app.services.scan_errors import public_failure_message
from app.services.scan_logging import redact
from app.workers.celery_app import celery_app, scan_repository

app = FastAPI(title="Banana Chain: Supply Chain Risk Detector")
app.include_router(scans_router)
app.include_router(history_router)
templates = Jinja2Templates(directory="templates")
SCAN_UPLOAD_ROOT = Path(tempfile.gettempdir()) / "banana-chain-scans"


class ScanError(Exception):
    """Something went wrong during a scan."""

    def __init__(self, message: str, status_code: int = 500) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def scan_project(
    url: str | None,
    files: list[UploadFile] | None,
) -> tuple[dict, list[dict]]:
    """Shared by /results and /api/scan.

    Save or clone, detect the build system, run Syft, and run Grype.
    Returns (sbom, findings). Raises ScanError with a user-friendly message.
    """
    # Browsers send an empty file when nothing was picked.
    files = [f for f in (files or []) if f.filename]
    url = url.strip() if url else None
    scan_id = uuid.uuid4()

    if not url and not files:
        raise ScanError("Enter a URL or upload files.", 400)

    if url and files:
        raise ScanError("Choose either a URL or upload files.", 400)

    if url:
        try:
            url, _owner, _repo = validate_and_normalize_github_url(url)
        except InvalidRepoUrl as e:
            raise ScanError(redact(str(e)), 422) from e

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)

        if files:
            for f in files:
                dest = tmp_dir / Path(f.filename).name
                with open(dest, "wb") as out:
                    shutil.copyfileobj(f.file, out)

            ctx = ScanContext(
                scan_id=scan_id,
                workspace_path=tmp_dir,
            )
            ctx.build_system = detect_build(ctx.workspace_path)

        else:
            try:
                ctx = ScanContext(
                    scan_id=scan_id,
                    repo_url=url,
                    workspace_path=tmp_dir / str(scan_id),
                )
                clone_repo(ctx)
                ctx.build_system = detect_build(ctx.workspace_path)

            except ValidationError as e:
                raise ScanError(
                    "Enter a valid GitHub repo URL, like https://github.com/owner/repo.",
                    400,
                ) from e

            except CloneError as e:
                raise ScanError(public_failure_message(e), e.error_code) from None

        try:
            sbom = run_syft.generate_sbom(tmp_dir)

        except Exception as e:
            raise ScanError(
                "There was an unforeseen error with one or more of your files."
            ) from e

        try:
            findings = run_grype.scan_sbom(sbom)

        except run_grype.GrypeError as e:
            raise ScanError(
                "We couldn't check this project for vulnerabilities. Please try again."
            ) from e

    return sbom, findings


def error_page(request: Request, message: str):
    return templates.TemplateResponse(
        request,
        "main.html",
        {"error": message},
    )


@app.get("/")
def home(request: Request):
    return templates.TemplateResponse(request, "main.html")


@app.get("/health")
def health():
    return {"api": "ok", "db": "ok"}


@app.post("/results")
def results(
    request: Request,
    url: Annotated[str | None, Form()] = None,
    files: Annotated[list[UploadFile] | None, File()] = None,
):
    try:
        sbom, findings = scan_project(url, files)

    except ScanError as e:
        return error_page(request, e.message)

    rows = run_grype.rows_from_findings(sbom, findings)

    return templates.TemplateResponse(
        request,
        "results.html",
        {
            "sbom": sbom,
            "rows": rows,
            "vulns_ok": True,
            "vulns": findings,
            "findings_text": run_grype.format_findings(findings),
        },
    )


def _save_uploads(
    files: list[UploadFile],
    scan_id: uuid.UUID,
) -> Path:
    scan_dir = SCAN_UPLOAD_ROOT / str(scan_id)
    scan_dir.mkdir(parents=True, exist_ok=False)

    try:
        for file in files:
            destination = scan_dir / Path(
                file.filename or "upload"
            ).name

            with destination.open("wb") as out:
                shutil.copyfileobj(file.file, out)

    except Exception:
        shutil.rmtree(scan_dir, ignore_errors=True)
        raise

    return scan_dir


@app.post("/api/scan")
def api_scan(
    session: Annotated[Session, Depends(get_session)],
    url: Annotated[str | None, Form()] = None,
    files: Annotated[list[UploadFile] | None, File()] = None,
    capture_build_deps: Annotated[bool, Form()] = False,
    cpu_limit: Annotated[float | None, Form()] = None,
    memory_limit_mb: Annotated[int | None, Form()] = None,
    timeout_seconds: Annotated[int | None, Form()] = None,
):
    files = [f for f in (files or []) if f.filename]
    url = url.strip() if url else None

    if not url and not files:
        raise HTTPException(400, "Enter a URL or upload files.")

    if url and files:
        raise HTTPException(400, "Choose either a URL or upload files.")

    overrides = {
        k: v
        for k, v in {
            "cpu_limit": cpu_limit,
            "memory_limit_mb": memory_limit_mb,
            "timeout_seconds": timeout_seconds,
        }.items()
        if v is not None
    }
    try:
        build_limits = BuildLimits(**overrides).model_dump()
    except ValidationError as exc:
        raise HTTPException(422, redact(exc.errors()[0]["msg"])) from exc

    # Repository scans use the existing database-backed API.
    if url:
        try:
            request = RepoScanCreate(repo_url=url)
        except ValidationError as exc:
            raise HTTPException(
                422, redact(exc.errors()[0]["msg"])
            ) from exc

        if capture_build_deps:
            accepted = create_and_enqueue_scan(
                request,
                session,
                capture_build_deps=True,
                build_limits=build_limits,
            )
        else:
            accepted = create_scan(request, session)

        return {
            "scan_id": str(accepted.scan_id),
            "task_id": str(accepted.scan_id),
            "status": "queued",
        }

    # Uploaded files retain Samuel's asynchronous workflow.
    scan_id = uuid.uuid4()
    upload_dir = _save_uploads(files, scan_id)

    try:
        task = scan_repository.apply_async(
            args=[
                str(scan_id),
                None,
                str(upload_dir),
            ],
            kwargs={
                "capture_build_deps": capture_build_deps,
                "build_limits": build_limits,
            },
            task_id=str(scan_id),
        )

    except Exception as exc:
        shutil.rmtree(upload_dir, ignore_errors=True)

        raise HTTPException(
            503,
            "The scan queue is unavailable. Please try again.",
        ) from exc

    return {
        "scan_id": str(scan_id),
        "task_id": task.id,
        "status": "queued",
    }


@app.get("/api/scan/{task_id}")
def scan_status(task_id: str):
    result = AsyncResult(task_id, app=celery_app)

    try:
        state = result.state
        info = result.info
        meta = info if isinstance(info, dict) else {}

        if state == "PENDING":
            return {
                "task_id": task_id,
                "status": "queued",
            }

        if state in {"STARTED", "PROGRESS", "RETRY"}:
            return {
                "task_id": task_id,
                "status": "running",
                "phase": meta.get("phase"),
            }

        if state == "SUCCESS":
            return {
                "task_id": task_id,
                "status": "done",
                "result": result.result,
            }

        if state in {"FAILURE", "REVOKED"}:
            return {
                "task_id": task_id,
                "status": "failed",
                "error": public_failure_message(info),
            }

    except Exception as exc:
        raise HTTPException(
            503,
            "The scan status service is unavailable.",
        ) from exc

    return {
        "task_id": task_id,
        "status": "running",
    }


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, port=5000)
