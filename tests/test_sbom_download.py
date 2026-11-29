"""Issue #72: expose the original CycloneDX SBOM for download."""

from uuid import uuid4

from fastapi.testclient import TestClient

from app import main
from app.workers import celery_app as worker

SAMPLE_SBOM = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.7",
    "version": 1,
    "components": [
        {
            "type": "library",
            "name": "requests",
            "version": "2.32.0",
            "purl": "pkg:pypi/requests@2.32.0",
            "bom-ref": "pkg:pypi/requests@2.32.0",
        }
    ],
    "dependencies": [
        {"ref": "pkg:pypi/requests@2.32.0"}
    ],
}


def test_worker_returns_original_cyclonedx_document(
    monkeypatch, tmp_path
):
    scan_id = str(uuid4())
    upload_dir = tmp_path / scan_id
    upload_dir.mkdir()

    (upload_dir / "requirements.txt").write_text(
        "requests==2.32.0",
        encoding="utf-8",
    )

    monkeypatch.setattr(worker, "SCAN_UPLOAD_ROOT", tmp_path)

    monkeypatch.setattr(
        worker.run_syft,
        "generate_sbom",
        lambda _path: SAMPLE_SBOM,
    )

    monkeypatch.setattr(
        worker.run_grype,
        "scan_sbom",
        lambda _sbom: [],
    )

    monkeypatch.setattr(
        worker,
        "_status",
        lambda *args, **kwargs: None,
    )

    result = worker.scan_repository.run(
        scan_id,
        None,
        str(upload_dir),
    )

    assert result["sbom"] == SAMPLE_SBOM
    assert result["component_count"] == 1
    assert result["vulns_ok"] is True


def test_completed_scan_exposes_original_sbom(monkeypatch):
    task_id = str(uuid4())

    class CompletedTask:
        state = "SUCCESS"

        def __init__(self):
            self.info = {}
            self.result = {
                "scan_id": task_id,
                "component_count": 1,
                "vulns_ok": True,
                "components": [],
                "findings": [],
                "sbom": SAMPLE_SBOM,
            }

    monkeypatch.setattr(
        main,
        "AsyncResult",
        lambda *args, **kwargs: CompletedTask(),
    )

    with TestClient(main.app) as client:
        response = client.get(f"/api/scan/{task_id}")

    assert response.status_code == 200
    assert response.json()["status"] == "done"
    assert response.json()["result"]["sbom"] == SAMPLE_SBOM


def test_pending_scan_does_not_expose_sbom(monkeypatch):
    task_id = str(uuid4())

    class PendingTask:
        state = "PENDING"
        info = None

    monkeypatch.setattr(
        main,
        "AsyncResult",
        lambda *args, **kwargs: PendingTask(),
    )

    with TestClient(main.app) as client:
        response = client.get(f"/api/scan/{task_id}")

    assert response.status_code == 200
    assert response.json()["status"] == "queued"
    assert "result" not in response.json()