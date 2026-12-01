
from unittest.mock import Mock
from uuid import UUID, uuid4

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_us_80_t_1_scan_submission_returns_queued(
    monkeypatch,
):
    from app.api.scans import get_session
    from app.schemas.repo_scan import ScanAccepted
    from app.schemas.scan import ScanStatus

    scan_id = uuid4()

    def fake_create_scan(request, session):
        assert str(request.repo_url) == (
            "https://github.com/pallets/flask"
        )

        return ScanAccepted(
            scan_id=scan_id,
            status=ScanStatus.QUEUED,
        )

    monkeypatch.setattr(
        "app.main.create_scan",
        fake_create_scan,
    )

    app.dependency_overrides[get_session] = lambda: None

    try:
        response = client.post(
            "/api/scan",
            data={
                "url": "https://github.com/pallets/flask"
            },
        )

        assert response.status_code == 200, response.text

        data = response.json()

        assert data["task_id"] == str(scan_id)
        assert data["scan_id"] == str(scan_id)
        assert data["status"] == "queued"

        UUID(data["scan_id"])

    finally:
        app.dependency_overrides.pop(get_session, None)


def test_us_80_t_1_scan_status_maps_pending_to_queued(monkeypatch):
    pending = Mock()
    pending.state = "PENDING"
    pending.info = None

    monkeypatch.setattr(
        "app.main.AsyncResult",
        lambda *args, **kwargs: pending,
    )

    response = client.get("/api/scan/test-task-id")

    assert response.status_code == 200
    assert response.json()["status"] == "queued"


def test_us_80_t_1_scan_status_maps_started_to_running(monkeypatch):
    running = Mock()
    running.state = "STARTED"
    running.info = {"phase": "scanning"}

    monkeypatch.setattr(
        "app.main.AsyncResult",
        lambda *args, **kwargs: running,
    )

    response = client.get("/api/scan/test-task-id")

    assert response.status_code == 200
    assert response.json()["status"] == "running"


def test_us_80_t_1_scan_status_maps_success_to_done(monkeypatch):
    result = {
        "component_count": 1,
        "vulns_ok": True,
        "components": [],
    }

    success = Mock()
    success.state = "SUCCESS"
    success.info = result
    success.result = result

    monkeypatch.setattr(
        "app.main.AsyncResult",
        lambda *args, **kwargs: success,
    )

    response = client.get("/api/scan/test-task-id")

    assert response.status_code == 200
    assert response.json()["status"] == "done"
    assert response.json()["result"] == result


def test_us_80_t_1_scan_status_maps_failure_to_failed(monkeypatch):
    failure = Mock()
    failure.state = "FAILURE"
    failure.info = Exception("Repository scan failed")

    monkeypatch.setattr(
        "app.main.AsyncResult",
        lambda *args, **kwargs: failure,
    )

    response = client.get("/api/scan/test-task-id")

    assert response.status_code == 200
    assert response.json()["status"] == "failed"


def test_worker_timeout_message_is_visible(monkeypatch):
    from app.services.scan_errors import ScanTimeout, TIMEOUT_MESSAGE
    failure = Mock()
    failure.state = "FAILURE"
    failure.info = ScanTimeout(TIMEOUT_MESSAGE)
    monkeypatch.setattr("app.main.AsyncResult", lambda *args, **kwargs: failure)
    response = client.get("/api/scan/test-task-id")
    assert response.json()["error"] == TIMEOUT_MESSAGE
