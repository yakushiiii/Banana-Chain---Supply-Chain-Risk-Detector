"""History endpoints: list past scans so the UI can show and reopen them.
"""

from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session, joinedload, selectinload

from app.api.scans import get_session
from models import Component, ComponentVulnerability, Sbom, Scan

router = APIRouter(prefix="/api", tags=["history"])

# Same mapping GET /scans/{id} uses, so the list and the detail agree.
STATUS_ALIASES = {"running": "scanning", "succeeded": "completed"}
FINISHED_WITH_SBOM = {"completed", "partial"}


class ScanListItem(BaseModel):
    scan_id: UUID
    status: str
    repo_url: str  # the "target" shown in History
    created_at: datetime
    completed_at: datetime | None
    component_count: int
    summary: dict | None  # severity bands etc., enough to draw the posture badge
    error_message: str | None


class ScanListPage(BaseModel):
    items: list[ScanListItem]
    total: int
    limit: int
    offset: int


@router.get(
    "/scans",
    response_model=ScanListPage,
    summary="List past scans, newest first",
)
def list_scans(
    session: Annotated[Session, Depends(get_session)],
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ScanListPage:
    total = session.scalar(select(func.count(Scan.id))) or 0
    scans = session.scalars(
        select(Scan)
        .options(joinedload(Scan.project))
        .order_by(Scan.created_at.desc(), Scan.id)  # id breaks ties so paging is stable
        .limit(limit)
        .offset(offset)
    ).all()

    # One grouped query for every scan on this page, not one query per scan.
    ids = [scan.id for scan in scans]
    counts: dict[UUID, int] = {}
    if ids:
        counts = dict(
            session.execute(
                select(Sbom.scan_id, func.count(Component.id))
                .join(Component, Component.sbom_id == Sbom.id)
                .where(Sbom.scan_id.in_(ids))
                .group_by(Sbom.scan_id)
            ).all()
        )

    items = []
    for scan in scans:
        status = STATUS_ALIASES.get(scan.status, scan.status)
        items.append(
            ScanListItem(
                scan_id=scan.id,
                status=status,
                repo_url=scan.project.repo_url,
                created_at=scan.created_at,
                completed_at=scan.finished_at if status == "completed" else None,
                component_count=counts.get(scan.id, 0) if status in FINISHED_WITH_SBOM else 0,
                summary=scan.summary,
                error_message=scan.error_message,
            )
        )
    return ScanListPage(items=items, total=total, limit=limit, offset=offset)

SEVERITY_RANK = {
    "Critical": 5,
    "High": 4,
    "Medium": 3,
    "Low": 2,
    "Unknown": 1,
    "None": 0,
    "Not checked": -1,
}

BAND_LABEL = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "unknown": "Unknown",
    "none": "None",
}


@router.get(
    "/scans/{scan_id}/result",
    summary="Load a completed or partial scan result for the UI",
)
def get_scan_result(
    scan_id: UUID,
    session: Annotated[Session, Depends(get_session)],
) -> dict:
    scan = session.scalar(
        select(Scan)
        .options(
            joinedload(Scan.sbom)
            .selectinload(Sbom.components)
            .selectinload(Component.vulnerability_matches)
            .joinedload(ComponentVulnerability.vulnerability),
            selectinload(Scan.findings),
        )
        .where(Scan.id == scan_id)
    )
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")

    status = STATUS_ALIASES.get(scan.status, scan.status)
    if status not in FINISHED_WITH_SBOM or scan.sbom is None:
        raise HTTPException(status_code=404, detail="Scan result not available")

    vulns_ok = status == "completed"
    components = []
    all_findings = []

    for comp in scan.sbom.components:
        comp_vulns = []
        for match in comp.vulnerability_matches:
            vuln = match.vulnerability
            band = BAND_LABEL.get((vuln.severity_band or "unknown").lower(), "Unknown")
            fixed_in = (
                [match.fixed_version]
                if match.fixed_version
                else list(vuln.fixed_versions or [])
            )
            refs = list(vuln.references or [])
            finding = {
                "purl": comp.purl,
                "name": comp.name,
                "version": comp.version,
                "vuln_id": vuln.osv_id,
                "aliases": list(vuln.aliases or []),
                "severity": band,
                "cvss": vuln.cvss_score,
                "normalized_cvss": vuln.cvss_score,
                "severity_band": band,
                "fixed_in": fixed_in,
                "description": vuln.summary or vuln.details,
                "references": refs,
                "url": refs[0] if refs else None,
                "recommended_upgrade": fixed_in[0] if fixed_in else None,
            }
            comp_vulns.append(finding)
            all_findings.append(finding)

        if comp.assessment_status == "not_assessed" and not vulns_ok:
            severity = "Not checked"
            vuln_count = None
        elif comp.risk_band:
            severity = BAND_LABEL.get(comp.risk_band.lower(), "Unknown")
            vuln_count = len(comp_vulns)
        elif comp_vulns:
            severity = max(
                (v["severity"] for v in comp_vulns),
                key=lambda s: SEVERITY_RANK.get(s, -1),
            )
            vuln_count = len(comp_vulns)
        else:
            severity = "None" if comp.assessment_status == "assessed" else "Not checked"
            vuln_count = 0 if comp.assessment_status == "assessed" else None

        components.append(
            {
                "name": comp.name,
                "version": comp.version,
                "type": comp.type,
                "purl": comp.purl,
                "vuln_count": vuln_count,
                "severity": severity,
                "rank": SEVERITY_RANK.get(severity, -1),
                "risk_score": comp.risk_score,
                "risk_band": comp.risk_band,
                "assessment_status": comp.assessment_status,
                "assessment_reason": comp.assessment_reason,
                "vulnerabilities": comp_vulns,
            }
        )

    components.sort(key=lambda row: row["rank"], reverse=True)

    scan_findings = [
        {
            "kind": f.kind,
            "ecosystem": f.ecosystem,
            "path": f.path,
            "severity": BAND_LABEL.get(f.severity.lower(), f.severity),
            "message": f.message,
        }
        for f in scan.findings
    ]

    return {
        "scan_id": str(scan.id),
        "status": status,
        "vulns_ok": vulns_ok,
        "error_message": scan.error_message,
        "component_count": len(components),
        "components": components,
        "sbom": scan.sbom.raw,
        "findings": all_findings,
        "scan_findings": scan_findings,
        "summary": scan.summary,
    }


@router.delete(
    "/scans/{scan_id}",
    status_code=204,
    response_class=Response,
    summary="Delete one finished scan and its owned data",
    responses={404: {"description": "Scan not found"}, 409: {"description": "Scan is still active"}},
)
def delete_scan(
    scan_id: UUID,
    session: Annotated[Session, Depends(get_session)],
) -> Response:
    # Lock the scan row while checking its state and deleting it. Fail closed
    # on unknown statuses; intermediate worker phases are not terminal.
    scan = session.scalar(select(Scan).where(Scan.id == scan_id).with_for_update())
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    if STATUS_ALIASES.get(scan.status, scan.status) not in {"completed", "partial", "failed"}:
        raise HTTPException(status_code=409, detail="An active scan cannot be deleted")
    # Database foreign keys cascade only through scan-owned rows. Do not
    # delete projects or shared vulnerability/EPSS records.
    session.execute(delete(Scan).where(Scan.id == scan_id))
    session.commit()
    return Response(status_code=204)
