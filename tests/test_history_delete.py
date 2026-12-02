from datetime import date
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.history import router
from app.api.scans import get_session
from models import (
    Component,
    ComponentVulnerability,
    EpssScore,
    Project,
    Sbom,
    Scan,
    ScanFinding,
    Vulnerability,
)


@pytest.fixture
def history_delete_data(engine):
    app = FastAPI()
    app.include_router(router)

    def session_override():
        with Session(engine) as session:
            yield session

    app.dependency_overrides[get_session] = session_override
    with Session(engine) as session:
        name = f"delete-{uuid4().hex}"
        project = Project(repo_url=f"https://github.com/test/{name}", owner="test", name=name)
        session.add(project)
        session.flush()
        scans = [Scan(project_id=project.id, status=status) for status in ("completed", "completed", "queued", "running")]
        session.add_all(scans)
        session.flush()
        target, other, queued, running = [scan.id for scan in scans]
        sbom = Sbom(scan_id=target, spec_version="1.6", raw={})
        session.add(sbom)
        session.flush()
        component = Component(sbom_id=sbom.id, name="demo", type="library", version="1")
        session.add(component)
        session.flush()
        other_sbom = Sbom(scan_id=other, spec_version="1.6", raw={})
        session.add(other_sbom)
        session.flush()
        other_component = Component(sbom_id=other_sbom.id, name="demo", type="library", version="1")
        advisory = f"CVE-test-{uuid4().hex}"
        observed = date(2026, 1, 1)
        session.add_all([other_component, Vulnerability(osv_id=advisory), EpssScore(cve_id=advisory, as_of=observed, score=0.1, percentile=0.2)])
        session.flush()
        match = ComponentVulnerability(component_id=component.id, osv_id=advisory)
        other_match = ComponentVulnerability(component_id=other_component.id, osv_id=advisory)
        finding = ScanFinding(scan_id=target, kind="test", severity="low", message="test finding")
        session.add_all([match, other_match, finding])
        session.flush()
        project_id, sbom_id, component_id = project.id, sbom.id, component.id
        match_id, other_match_id, finding_id = match.id, other_match.id, finding.id
        session.commit()
    try:
        with TestClient(app) as client:
            yield client, (target, other, queued, running, project_id, sbom_id, component_id, match_id, other_match_id, finding_id, advisory, observed)
    finally:
        with Session(engine) as session:
            project = session.get(Project, project_id)
            if project is not None:
                session.delete(project)
                session.flush()
            for obj in (session.get(Vulnerability, advisory), session.get(EpssScore, (advisory, observed))):
                if obj is not None:
                    session.delete(obj)
            session.commit()


def test_delete_finished_scan_cascades_and_preserves_project_and_other_scan(engine, history_delete_data):
    client, (target, other, queued, running, project, sbom, component, match, other_match, finding, advisory, observed) = history_delete_data
    response = client.delete(f"/api/scans/{target}")
    assert response.status_code == 204
    assert response.content == b""
    assert client.delete(f"/api/scans/{target}").status_code == 404
    assert client.get(f"/api/scans/{target}/result").status_code == 404
    with Session(engine) as session:
        assert session.get(Scan, target) is None
        assert session.get(Sbom, sbom) is None
        assert session.get(Component, component) is None
        assert session.get(Project, project) is not None
        assert session.get(ComponentVulnerability, match) is None
        assert session.get(ScanFinding, finding) is None
        assert session.get(ComponentVulnerability, other_match) is not None
        assert session.get(Vulnerability, advisory) is not None
        assert session.get(EpssScore, (advisory, observed)) is not None
        assert all(session.get(Scan, id) is not None for id in (other, queued, running))
    ids = {item["scan_id"] for item in client.get("/api/scans").json()["items"]}
    assert str(target) not in ids


def test_delete_missing_or_active_scan_preserves_rows(engine, history_delete_data):
    client, (target, other, queued, running, project, _sbom, component, match, _other_match, finding, _advisory, _observed) = history_delete_data
    assert client.delete(f"/api/scans/{uuid4()}").status_code == 404
    for id in (queued, running):
        assert client.delete(f"/api/scans/{id}").status_code == 409
    with Session(engine) as session:
        assert set(session.scalars(select(Scan.id).where(Scan.project_id == project))) == {target, other, queued, running}
        assert session.get(Component, component) is not None
        assert session.get(ComponentVulnerability, match) is not None
        assert session.get(ScanFinding, finding) is not None
