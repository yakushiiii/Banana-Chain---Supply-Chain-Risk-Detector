"""Background repository and uploaded-file scanning."""

import logging
import os
import shutil
import tempfile
from pathlib import Path
from uuid import UUID

from celery import Celery

from app import run_grype, run_syft
from app.pipeline.ingest.url import (
    validate_and_normalize_github_url,
)
from app.schemas import ScanContext
from app.services.build_detect import detect_build
from app.services.clone import clone_repo
from app.services.scan_persistence import (
    fail_scan,
    persist_scan_results,
    start_scan,
    update_scan_status,
)

logger = logging.getLogger(__name__)

SCAN_UPLOAD_ROOT = (
    Path(tempfile.gettempdir()) / "banana-chain-scans"
)

celery_app = Celery(
    "banana_chain",
    broker=os.getenv(
        "CELERY_BROKER_URL",
        os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0"),
    ),
    backend=os.getenv(
        "CELERY_RESULT_BACKEND",
        "redis://127.0.0.1:6379/1",
    ),
)

celery_app.conf.update(
    task_track_started=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_soft_time_limit=int(
        os.getenv("CELERY_SOFT_TIME_LIMIT", "300")
    ),
    task_time_limit=int(
        os.getenv("CELERY_HARD_TIME_LIMIT", "360")
    ),
)


def _status(task, status: str, **extra):
    task.update_state(
        state="PROGRESS",
        meta={
            "status": status,
            **extra,
        },
    )


@celery_app.task(bind=True, name="scan_repository")
def scan_repository(
    self,
    scan_id: str,
    repo_url: str | None = None,
    upload_dir: str | None = None,
):
    """Process a database-backed scan or uploaded files."""

    scan_uuid = UUID(scan_id)
    database_scan = repo_url is None and upload_dir is None
    database_started = False
    upload_path = None
    commit_sha = None

    def progress(phase: str, db_status: str):
        if database_started:
            update_scan_status(scan_uuid, db_status)

        _status(
            self,
            "running",
            scan_id=scan_id,
            phase=phase,
        )

    try:
        if database_scan:
            repo_url = start_scan(scan_uuid)
            database_started = True

        if bool(repo_url) == bool(upload_dir):
            raise ValueError(
                "Provide exactly one scan source."
            )

        with tempfile.TemporaryDirectory(
            prefix=f"scan-{scan_uuid}-"
        ) as tmp:
            tmp_dir = Path(tmp)

            if repo_url:
                progress("cloning", "cloning")

                normalized_url, _, _ = (
                    validate_and_normalize_github_url(
                        repo_url
                    )
                )

                ctx = ScanContext(
                    scan_id=scan_uuid,
                    repo_url=normalized_url,
                    workspace_path=tmp_dir / "repo",
                )

                clone_repo(ctx)
                commit_sha = ctx.commit_sha

            else:
                progress("preparing", "scanning")

                expected = (
                    SCAN_UPLOAD_ROOT / str(scan_uuid)
                ).resolve()

                source = Path(upload_dir).resolve()

                if source != expected or not source.is_dir():
                    raise ValueError(
                        "Uploaded scan files are unavailable."
                    )

                upload_path = source

                for item in source.iterdir():
                    destination = tmp_dir / item.name

                    if item.is_dir():
                        shutil.copytree(item, destination)
                    else:
                        shutil.copy2(item, destination)

                ctx = ScanContext(
                    scan_id=scan_uuid,
                    workspace_path=tmp_dir,
                )

            progress("detecting build system", "scanning")

            ctx.build_system = detect_build(
                ctx.workspace_path
            )

            progress("scanning", "scanning")

            sbom = run_syft.generate_sbom(
                ctx.workspace_path
            )

            progress("analyzing", "matching")

            try:
                findings = run_grype.scan_sbom(sbom)
            except run_grype.GrypeError:
                if database_started:
                    persist_scan_results(
                        scan_uuid,
                        sbom,
                        commit_sha,
                        partial=True,
                    )

                raise

            rows = run_grype.rows_from_findings(
                sbom,
                findings,
            )

            if database_started:
                progress("saving results", "persisting")

                persist_scan_results(
                    scan_uuid,
                    sbom,
                    commit_sha,
                )

            return {
                "scan_id": scan_id,
                "component_count": len(rows),
                "vulns_ok": True,
                "components": rows,
                "findings": findings,
                "sbom": sbom,
            }

    except Exception:
        logger.exception("Scan %s failed", scan_id)

        if database_started:
            try:
                fail_scan(
                    scan_uuid,
                    "Scan failed. Please try again.",
                )
            except Exception:
                logger.exception(
                    "Could not persist scan failure."
                )

        raise

    finally:
        if upload_path is not None:
            shutil.rmtree(
                upload_path,
                ignore_errors=True,
            )