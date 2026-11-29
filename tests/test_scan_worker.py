from uuid import uuid4

import pytest
from sqlalchemy.orm import Session

from app.services import scan_persistence
from app.workers import celery_app as worker
from models import Project, Scan

SAMPLE_SBOM = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "components": [
        {
            "name": "requests",
            "version": "2.31.0",
            "type": "library",
            "purl": "pkg:pypi/requests@2.31.0",
        }
    ],
}


@pytest.fixture
def queued_scan(engine, monkeypatch):
    monkeypatch.setattr(
        scan_persistence, "get_engine", lambda: engine
    )

    with Session(engine) as session:
        project = Project(
            repo_url=f"https://github.com/test/worker-{uuid4().hex}",
            owner="test",
            name="worker-test",
        )
        session.add(project)
        session.flush()

        scan = Scan(
            project_id=project.id,
            status="queued",
        )
        session.add(scan)
        session.flush()

        project_id = project.id
        scan_id = scan.id
        session.commit()

    yield scan_id

    with Session(engine) as session:
        project = session.get(Project, project_id)
        if project is not None:
            session.delete(project)
            session.commit()


@pytest.fixture
def mock_scanners(monkeypatch):
    def fake_clone(ctx):
        ctx.workspace_path.mkdir(parents=True)
        ctx.commit_sha = "a" * 40

    monkeypatch.setattr(
        worker, "clone_repo", fake_clone
    )
    monkeypatch.setattr(
        worker, "detect_build", lambda path: None
    )
    monkeypatch.setattr(
        worker.run_syft,
        "generate_sbom",
        lambda path: SAMPLE_SBOM,
    )
    monkeypatch.setattr(
        worker.run_grype,
        "scan_sbom",
        lambda sbom: [],
    )
    monkeypatch.setattr(
        worker, "_status", lambda *args, **kwargs: None
    )


def test_worker_completes_and_persists_scan(
    engine, queued_scan, mock_scanners
):
    result = worker.scan_repository.run(str(queued_scan))

    assert result["component_count"] == 1
    assert result["vulns_ok"] is True

    with Session(engine) as session:
        scan = session.get(Scan, queued_scan)

        assert scan.status == "completed"
        assert scan.started_at is not None
        assert scan.finished_at is not None
        assert scan.commit_sha == "a" * 40
        assert scan.error_message is None

        assert scan.sbom is not None
        assert scan.sbom.raw == SAMPLE_SBOM
        assert len(scan.sbom.components) == 1
        assert scan.sbom.components[0].name == "requests"


def test_worker_preserves_partial_sbom(
    engine, queued_scan, mock_scanners, monkeypatch
):
    def fail_grype(sbom):
        raise worker.run_grype.GrypeError(
            "Scanner unavailable"
        )

    monkeypatch.setattr(
        worker.run_grype, "scan_sbom", fail_grype
    )

    with pytest.raises(worker.run_grype.GrypeError):
        worker.scan_repository.run(str(queued_scan))

    with Session(engine) as session:
        scan = session.get(Scan, queued_scan)

        assert scan.status == "partial"
        assert scan.finished_at is not None
        assert scan.error_message is not None
        assert scan.sbom is not None
        assert len(scan.sbom.components) == 1


def test_worker_records_clone_failure(
    engine, queued_scan, mock_scanners, monkeypatch
):
    def fail_clone(ctx):
        raise RuntimeError("Clone failed")

    monkeypatch.setattr(
        worker, "clone_repo", fail_clone
    )

    with pytest.raises(RuntimeError, match="Clone failed"):
        worker.scan_repository.run(str(queued_scan))

    with Session(engine) as session:
        scan = session.get(Scan, queued_scan)

        assert scan.status == "failed"
        assert scan.finished_at is not None
        assert scan.error_message is not None
        assert scan.sbom is None

def test_worker_rejects_unknown_scan(
    engine, monkeypatch, mock_scanners
):
    monkeypatch.setattr(
        scan_persistence, "get_engine", lambda: engine
    )

    with pytest.raises(ValueError, match="Scan record not found"):
        worker.scan_repository.run(str(uuid4()))