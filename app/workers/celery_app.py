"""Background repository and uploaded-file scanning."""

import json
import logging
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from uuid import UUID, uuid4

from celery import Celery

from app import run_grype, run_syft
from app.pipeline.ingest.url import (
    validate_and_normalize_github_url,
)
from app.schemas import Finding, ScanContext
from app.services.analyzers import ANALYZERS
from app.services.assessment import (
    assess_components,
    check_files,
    normalize_severity,
    scan_summary,
    unique_components,
)
from app.services.build_deps import normalize_build_deps
from app.services.build_detect import detect_build
from app.services.build_runner import BuildLimits, run_build
from app.services.clone import CloneError, clone_repo
from app.services.scan_errors import (
    PARTIAL_MESSAGE,
    InvalidSbom,
    SyftError,
    is_timeout,
    safe_failure,
)
from app.services.scan_logging import scan_context, stage
from app.services.scan_persistence import (
    fail_scan,
    persist_assessment,
    persist_scan_results,
    start_scan,
    update_scan_status,
)
from app.services.workspace import clean_stale_workspaces, remove_workspace, workspace

logger = logging.getLogger(__name__)

SCAN_UPLOAD_ROOT = (
    Path(tempfile.gettempdir()) / "banana-chain-scans"
)
RETRYABLE_CLONE_CODES = [502, 503, 504]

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
    beat_schedule={
        "clean-stale-scan-workspaces": {
            "task": "clean_scan_workspaces",
            "schedule": 300.0,
        },
    },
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


@celery_app.task(name="clean_scan_workspaces")
def clean_scan_workspaces():
    # A live scan must finish or be killed well before it becomes stale.
    max_age = int(os.getenv("SCAN_WORKSPACE_MAX_AGE", "3600"))
    if max_age <= int(celery_app.conf.task_time_limit) + 60:
        raise ValueError("Workspace maximum age must exceed the hard scan limit by at least 60 seconds.")
    return clean_stale_workspaces(max_age)


def _status(task, status: str, **extra):
    task.update_state(
        state="PROGRESS",
        meta={
            "status": status,
            **extra,
        },
    )

def _merge_components_into_sbom(sbom: dict, components: list) -> None:
    existing = sbom.setdefault("components", [])
    seen_purls = {c.get("purl") for c in existing if c.get("purl")}
    seen_keys = {(c.get("name"), c.get("version")) for c in existing}

    for comp in components:
        if comp.purl and comp.purl in seen_purls:
            continue
        if not comp.purl and (comp.name, comp.version) in seen_keys:
            continue
        if comp.purl:
            seen_purls.add(comp.purl)
        seen_keys.add((comp.name, comp.version))
        entry = {
            "name": comp.name,
            "type": comp.type,
            "properties": [
                {"name": p.name, "value": p.value} for p in comp.properties
            ],
        }
        if comp.version is not None:
            entry["version"] = comp.version
        if comp.purl is not None:
            entry["purl"] = comp.purl
        cpe = next((p.value for p in comp.properties if p.name == "cpe"), None)
        if cpe:
            entry["cpe"] = cpe
        existing.append(entry)


@celery_app.task(bind=True, name="scan_repository")
def scan_repository(
    self,
    scan_id: str,
    repo_url: str | None = None,
    upload_dir: str | None = None,
    capture_build_deps: bool = False,
    build_limits: dict | None = None,
):
    """Process a database-backed scan or uploaded files."""

    with scan_context(scan_id):
        return _scan_repository(self, scan_id, repo_url, upload_dir, capture_build_deps, build_limits)


def _scan_repository(self, scan_id, repo_url, upload_dir, capture_build_deps, build_limits):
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
            with stage(logger, "starting"):
                repo_url = start_scan(scan_uuid)
            database_started = True

        if bool(repo_url) == bool(upload_dir):
            raise ValueError(
                "Provide exactly one scan source."
            )

        with workspace(scan_uuid) as tmp_dir:

            if repo_url:
                progress("cloning", "cloning")

                with stage(logger, "validating URL"):
                    normalized_url, _, _ = validate_and_normalize_github_url(repo_url)

                ctx = ScanContext(
                    scan_id=scan_uuid,
                    repo_url=normalized_url,
                    workspace_path=tmp_dir / "repo",
                )

                with stage(logger, "cloning"):
                    for attempt in range(2):
                        try:
                            clone_repo(ctx)
                            break
                        except CloneError as e:
                            if e.error_code not in RETRYABLE_CLONE_CODES or attempt == 1:
                                raise 
                            logger.warning("Clone failed (%s), retrying once", e.error_code)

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

                with stage(logger, "preparing"):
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

            with stage(logger, "detecting build system"):
                ctx.build_system = detect_build(ctx.workspace_path)

            progress("analyzing build", "scanning")
            build_components = []
            with stage(logger, "analyzing build"):
                for analyzer in ANALYZERS:
                    try:
                        build_components.extend(analyzer.analyze(ctx))
                    except Exception: # noqa: BLE001 - one analyzer must not fail the scan
                        logger.warning("Analyzer %s failed", analyzer.name)

            progress("scanning", "scanning")

            with stage(logger, "scanning"):
                try:
                    sbom = run_syft.generate_sbom(ctx.workspace_path)
                except json.JSONDecodeError:
                    raise InvalidSbom() from None
                except (OSError, subprocess.CalledProcessError):
                    raise SyftError() from None
                if (
                    not isinstance(sbom, dict)
                    or sbom.get("bomFormat") != "CycloneDX"
                    or not isinstance(sbom.get("specVersion"), str)
                    or not sbom["specVersion"]
                    or not isinstance(sbom.get("components", []), list)
                    or any(not isinstance(c, dict) or not c.get("name") or not c.get("type")
                           for c in sbom.get("components", []))
                ):
                    raise InvalidSbom()
                
                sandbox_findings: list[Finding] = []
                if capture_build_deps:
                    progress("building in sandbox", "scanning")
                    with stage(logger, "sandboxed build"):
                        try:
                            limits = BuildLimits(**build_limits) if build_limits else None
                            build_res = run_build(ctx.workspace_path, ctx.build_system, limits=limits, capture_deps=True)
                            logger.info("Sandboxed build status=%s (detection=%s)", build_res.status, ctx.build_system)
                            if build_res.status == "success" and build_res.captured_deps:
                                captured = normalize_build_deps(build_res.captured_deps)
                                logger.info("Sandboxed build captured %d components: %s", len(captured), [c.name for c in captured])
                                _merge_components_into_sbom(sbom, captured)
                            elif build_res.status not in {"skipped"}:
                                logger.warning("Sandboxed build %s (code=%s): %s", build_res.status, build_res.exit_code, (build_res.log_tail or "")[-500:])
                                sandbox_findings.append(
                                    Finding(
                                        kind="sandbox_build",
                                        severity="medium",
                                        message=build_res.error_message
                                        or "Sandboxed C/C++ build failed; showing static SBOM only.",
                                    )
                                )
                        except Exception:
                            logger.warning("Sandboxed build failed unexpectedly", exc_info=True)   
                            sandbox_findings.append(
                                Finding(
                                    kind="sandbox_build",
                                    severity="medium",
                                    message="Sandboxed C/C++ build failed unexpectedly; showing static SBOM only.",
                                )
                            )
            if build_components:
                _merge_components_into_sbom(sbom, build_components)

            component_ids = [uuid4() for _ in unique_components(sbom)]
            progress("saving SBOM", "persisting")
            with stage(logger, "persisting SBOM"):
                if database_started:
                    persist_scan_results(scan_uuid, sbom, commit_sha, finalize=False,
                                         component_ids=component_ids)

            progress("checking files", "checking_files")
            with stage(logger, "checking files"):
                file_findings = check_files(ctx.workspace_path)
                file_findings.extend(sandbox_findings)

            progress("analyzing", "matching")
            partial = False
            findings = []
            with stage(logger, "matching"):
                # A single bounded retry of a non-timeout scanner failure.
                for attempt in range(2):
                    try:
                        findings = run_grype.scan_sbom(sbom)
                        break
                    except run_grype.GrypeError as exc:
                        if is_timeout(exc):
                            raise
                        if attempt == 1:
                            partial = True
                            logger.warning("Vulnerability assessment incomplete")

            progress("scoring", "scoring")
            with stage(logger, "scoring"):
                rows, associations, unmatched = assess_components(sbom, findings, partial=partial)
                if unmatched:
                    file_findings.append(Finding(
                        kind="unmapped_vulnerability", severity="unknown",
                        message="Some Grype matches could not be mapped to SBOM components.",
                    ))
                summary = scan_summary(scan_uuid, rows, associations, file_findings)
                for finding in findings:
                    score, band, estimated = normalize_severity(finding)
                    finding.update(normalized_cvss=score, severity_band=band, cvss_estimated=estimated)

        # Finish workspace cleanup before marking the scan terminal.
        if upload_path is not None:
            remove_workspace(upload_path)
            upload_path = None

        if database_started:
            with stage(logger, "persisting assessment"):
                persist_assessment(scan_uuid, component_ids, rows, associations, file_findings,
                                   summary, partial=partial)

        return {
            "scan_id": scan_id,
            "component_count": len(rows),
            "vulns_ok": not partial,
            "components": rows,
            "findings": findings,
            "scan_findings": [finding.model_dump(mode="json") for finding in file_findings],
            "summary": summary.model_dump(mode="json"),
            "sbom": sbom,
            "build_components": [c.model_dump(mode="json") for c in build_components],
            "status": "partial" if partial else "completed",
            "error_message": PARTIAL_MESSAGE if partial else None,
        }

    except Exception as exc:  # noqa: BLE001
        failure = safe_failure(exc)
        logger.error("Scan failed: %s (%s)", failure, type(exc).__name__)

        if database_started:
            try:
                fail_scan(
                    scan_uuid,
                    str(failure),
                )
            except Exception: #noqa: BLE001
                logger.error("Could not persist scan failure.")

        raise failure from None

    finally:
        if upload_path is not None:
            try:
                remove_workspace(upload_path)
            except OSError:
                logger.error("Could not clean uploaded files.")
