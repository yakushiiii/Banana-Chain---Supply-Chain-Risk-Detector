"""Database persistence for asynchronous repository scans."""

from datetime import UTC, datetime
from functools import lru_cache
from uuid import UUID

from sqlalchemy import create_engine
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.services.assessment import unique_components
from app.services.sbom_persistence import bulk_insert_components
from app.services.scan_errors import PARTIAL_MESSAGE
from models import ComponentVulnerability, Sbom, Scan, ScanFinding, Vulnerability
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
    finalize: bool = True,
    component_ids: list[UUID] | None = None,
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

        rows = []
        for i, item in enumerate(unique_components(sbom)):
            row = {
                "sbom_id": saved_sbom.id,
                "name": item["name"],
                "version": item.get("version"),
                "purl": item.get("purl") or None,
                "type": item["type"],
                "licenses": item.get("licenses"),
                "properties": item.get("properties"),
                "assessment_status": "not_assessed",
            }
            if component_ids is not None:
                row["id"] = component_ids[i]
            rows.append(row)

        component_count = bulk_insert_components(
            session,
            iter(rows),
        )

        scan.commit_sha = commit_sha
        if finalize:
            scan.status = "partial" if partial else "completed"
            scan.finished_at = datetime.now(UTC)
            scan.error_message = PARTIAL_MESSAGE if partial else None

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


def persist_assessment(scan_id, component_ids, rows, associations, file_findings, summary, *, partial):
    """Commit the assessment and final status atomically after workspace cleanup."""
    with Session(get_engine()) as session:
        scan = session.get(Scan, scan_id, with_for_update=True)
        if scan is None or scan.sbom is None or scan.status != "scoring":
            raise ValueError("Scan is not ready for assessment persistence.")
        components = {component.id: component for component in scan.sbom.components}
        if set(components) != set(component_ids) or not len(rows) == len(associations) == len(component_ids):
            raise ValueError("Assessment does not match persisted SBOM components.")

        # Advisory metadata is global. Package-specific fix versions stay on
        # associations (or in the original Grype result), not the global cache.
        advisories = {}
        for matches in associations:
            for finding in matches:
                key = finding["vuln_id"]
                current = advisories.get(key)
                if current is None or (finding["cvss"] if finding["cvss"] is not None else -1) > (current["cvss"] if current["cvss"] is not None else -1):
                    advisories[key] = finding
        # Consistent lock ordering for concurrent scans.
        for key, finding in sorted(advisories.items()):
            values = {
                "osv_id": key, "aliases": finding.get("aliases") or [],
                "cvss_score": finding["cvss"], "severity_band": finding["severity_band"],
                "cached_at": datetime.now(UTC),
            }
            # Grype may omit these fields. Do not overwrite previously cached
            # details with null or an empty list just because a source omitted them.
            if finding.get("description"):
                values["details"] = finding["description"]
            if finding.get("references"):
                values["references"] = [{"url": url, "type": "ADVISORY"} for url in finding["references"]]
            statement = insert(Vulnerability).values(**values)
            session.execute(statement.on_conflict_do_update(
                index_elements=[Vulnerability.osv_id],
                set_={k: v for k, v in values.items() if k != "osv_id"},
            ))
        for component_id, row, matches in zip(component_ids, rows, associations, strict=True):
            component = components[component_id]
            for field in ("risk_score", "risk_band", "assessment_status", "assessment_reason"):
                setattr(component, field, row[field])
            for finding in matches:
                versions = finding.get("fixed_in") or []
                session.add(ComponentVulnerability(
                    component_id=component_id, osv_id=finding["vuln_id"],
                    fixed_version=versions[0] if len(versions) == 1 else None,
                ))
        for finding in file_findings:
            session.add(ScanFinding(scan_id=scan_id, **finding.model_dump()))
        scan.summary = summary.model_dump(mode="json")
        scan.status = "partial" if partial else "completed"
        scan.error_message = PARTIAL_MESSAGE if partial else None
        scan.finished_at = datetime.now(UTC)
        session.commit()
