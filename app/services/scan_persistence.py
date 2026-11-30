"""Database persistence for asynchronous repository scans."""

from datetime import UTC, datetime
from functools import lru_cache
from uuid import UUID

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.services.sbom_persistence import bulk_insert_components
from models import Sbom, Scan
from settings import settings


@lru_cache(maxsize=1)
def get_engine():
    return create_engine(
        settings.database_url,
        pool_pre_ping=True,
    )


def start_scan(scan_id: UUID) -> str:
    """Load the repository URL and mark the scan as started."""

    with Session(get_engine()) as session:
        scan = session.get(Scan, scan_id)

        if scan is None:
            raise ValueError("Scan record not found.")

        if scan.status != "queued":
            raise ValueError("Scan is no longer queued.")

        repo_url = scan.project.repo_url

        scan.status = "cloning"
        scan.started_at = datetime.now(UTC)
        scan.error_message = None

        session.commit()

        return repo_url


def update_scan_status(
    scan_id: UUID,
    status: str,
) -> None:
    with Session(get_engine()) as session:
        scan = session.get(Scan, scan_id)

        if scan is None:
            raise ValueError("Scan record not found.")

        scan.status = status

        session.commit()


def persist_scan_results(
    scan_id: UUID,
    sbom: dict,
    commit_sha: str | None = None,
    *,
    partial: bool = False,
) -> int:
    """Persist an SBOM and its components atomically using bulk inserts."""

    with Session(get_engine()) as session:
        scan = session.get(
            Scan,
            scan_id,
            with_for_update=True,
        )

        if scan is None:
            raise ValueError("Scan record not found.")

        saved_sbom = Sbom(
            scan_id=scan_id,
            spec_version=sbom["specVersion"],
            raw=sbom,
        )

        session.add(saved_sbom)
        session.flush()

        seen_purls = set()
        rows = []

        for item in sbom.get("components", []):
            purl = item.get("purl") or None

            if purl:
                if purl in seen_purls:
                    continue

                seen_purls.add(purl)

            rows.append(
                {
                    "sbom_id": saved_sbom.id,
                    "name": item["name"],
                    "version": item.get("version"),
                    "purl": purl,
                    "type": item["type"],
                    "licenses": item.get("licenses"),
                    "properties": item.get("properties"),
                    "assessment_status": "not_assessed",
                }
            )

        component_count = bulk_insert_components(
            session,
            iter(rows),
        )

        scan.commit_sha = commit_sha
        scan.status = "partial" if partial else "completed"
        scan.finished_at = datetime.now(UTC)
        scan.error_message = (
            "Vulnerability assessment was incomplete."
            if partial
            else None
        )

        session.commit()

        return component_count

def fail_scan(
    scan_id: UUID,
    message: str,
) -> None:
    with Session(get_engine()) as session:
        scan = session.get(Scan, scan_id)

        if scan is None:
            return

        if scan.status in {"completed", "partial"}:
            return

        scan.status = "failed"
        scan.error_message = message
        scan.finished_at = datetime.now(UTC)

        session.commit()