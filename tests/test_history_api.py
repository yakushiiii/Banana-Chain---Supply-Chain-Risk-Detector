"""GET /api/scans: the History list.

Uses the `engine` fixture from tests/conftest.py (migrated banana_test database).
If your fixture has a different name, change it in `client` and `seed` below.
"""

from datetime import UTC, datetime, timedelta

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.api.history import router
from app.api.scans import get_session
from models import Component, Project, Sbom, Scan

T0 = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)


def at(minutes: int) -> datetime:
    return T0 + timedelta(minutes=minutes)


def seed_scan(session, project, *, created_at, status="completed", components=0, summary=None, error=None):
    scan = Scan(
        project_id=project.id,
        status=status,
        created_at=created_at,
        summary=summary,
        error_message=error,
    )
    session.add(scan)
    session.flush()
    if components:
        sbom = Sbom(scan_id=scan.id, spec_version="1.6", raw={})
        session.add(sbom)
        session.flush()
        session.add_all(
            Component(sbom_id=sbom.id, name=f"pkg-{i}", type="library") for i in range(components)
        )
    return scan


def seed(engine, specs):
    """Create one project and one scan per spec. Returns scan ids in spec order."""
    with Session(engine) as session:
        repo_url="https://github.com/psf/requests"
        project = session.query(Project).filter_by(repo_url=repo_url).one_or_none()
        if project is None:
            project = Project(repo_url=repo_url, owner="psf", name="requests")
            session.add(project)
            session.flush()
        ids = [seed_scan(session, project, **spec).id for spec in specs]
        session.commit()
    return ids

@pytest.fixture(autouse=True)
def clean_db(engine):
    with Session(engine) as session:
        session.query(Project).delete()
        session.commit()


@pytest.fixture
def client(engine):
    api = FastAPI()
    api.include_router(router)

    def override_session():
        with Session(engine) as session:
            yield session

    api.dependency_overrides[get_session] = override_session
    return TestClient(api)


def test_empty_history(client):
    body = client.get("/api/scans").json()
    assert body == {"items": [], "total": 0, "limit": 20, "offset": 0}


def test_newest_first_with_paging(client, engine):
    old, mid, new = seed(engine, [{"created_at": at(0)}, {"created_at": at(1)}, {"created_at": at(2)}])

    first = client.get("/api/scans", params={"limit": 2}).json()
    assert [item["scan_id"] for item in first["items"]] == [str(new), str(mid)]
    assert first["total"] == 3

    second = client.get("/api/scans", params={"limit": 2, "offset": 2}).json()
    assert [item["scan_id"] for item in second["items"]] == [str(old)]


def test_item_fields_and_component_counts(client, engine):
    summary = {"component_count": 3, "vulnerabilities_by_band": {"critical": 1}}
    done, failed = seed(
        engine,
        [
            {"created_at": at(1), "components": 3, "summary": summary},
            # A failed scan can hold a partial SBOM; the list still reports 0, like GET /scans/{id}.
            {"created_at": at(2), "status": "failed", "components": 2, "error": "Clone failed"},
        ],
    )

    by_id = {item["scan_id"]: item for item in client.get("/api/scans").json()["items"]}

    assert by_id[str(done)]["status"] == "completed"
    assert by_id[str(done)]["repo_url"] == "https://github.com/psf/requests"
    assert by_id[str(done)]["component_count"] == 3
    assert by_id[str(done)]["summary"] == summary

    assert by_id[str(failed)]["status"] == "failed"
    assert by_id[str(failed)]["component_count"] == 0
    assert by_id[str(failed)]["error_message"] == "Clone failed"


@pytest.mark.parametrize("params", [{"limit": 0}, {"limit": 101}, {"offset": -1}])
def test_invalid_paging_is_rejected(client, params):
    assert client.get("/api/scans", params=params).status_code == 422

