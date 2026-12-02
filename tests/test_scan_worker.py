from uuid import uuid4

import pytest
from billiard.exceptions import SoftTimeLimitExceeded
from sqlalchemy.orm import Session

from app.schemas import Component, ComponentProperty, Confidence
from app.services import scan_persistence
from app.services.clone import CloneError
from app.services.scan_errors import TIMEOUT_MESSAGE, SafeScanFailure, ScanTimeout
from app.services.workspace import workspace_root
from app.workers import celery_app as worker
from app.workers.celery_app import _merge_components_into_sbom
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
        assert scan.sbom.components[0].risk_score == 0.0
        assert scan.summary == result["summary"]


def test_worker_preserves_partial_sbom(
    engine, queued_scan, mock_scanners, monkeypatch
):
    attempts = []

    def fail_grype(sbom):
        attempts.append(sbom)
        raise worker.run_grype.GrypeError(
            "Scanner unavailable"
        )

    monkeypatch.setattr(
        worker.run_grype, "scan_sbom", fail_grype
    )

    def missing_manifest(ctx):
        ctx.workspace_path.mkdir(parents=True)
        (ctx.workspace_path / "poetry.lock").touch()

    monkeypatch.setattr(worker, "clone_repo", missing_manifest)
    result = worker.scan_repository.run(str(queued_scan))
    assert len(attempts) == 2
    assert result["status"] == "partial"
    assert result["vulns_ok"] is False
    assert result["components"][0]["severity"] == "Not checked"
    assert result["sbom"] == SAMPLE_SBOM
    assert result["error_message"]

    with Session(engine) as session:
        scan = session.get(Scan, queued_scan)

        assert scan.status == "partial"
        assert scan.finished_at is not None
        assert scan.error_message is not None
        assert scan.sbom is not None
        assert len(scan.sbom.components) == 1
        assert scan.sbom.components[0].risk_score is None
        assert scan.sbom.components[0].assessment_status == "not_assessed"
        assert scan.summary["not_assessed_count"] == 1
        assert scan.summary["findings_count"] == 1
        assert scan.findings[0].kind == "missing_manifest"


def test_worker_records_clone_failure(
    engine, queued_scan, mock_scanners, monkeypatch
):
    def fail_clone(ctx):
        raise RuntimeError("Clone failed")

    monkeypatch.setattr(
        worker, "clone_repo", fail_clone
    )

    with pytest.raises(SafeScanFailure, match="Scan failed"):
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

    with pytest.raises(SafeScanFailure, match="Scan failed"):
        worker.scan_repository.run(str(uuid4()))

def test_worker_soft_timeout_fails_and_cleans_workspace(
    engine, queued_scan, mock_scanners, monkeypatch, tmp_path
):
    monkeypatch.setenv("SCAN_WORKSPACE_ROOT", str(tmp_path / "workspaces"))

    def timeout(path):
        raise SoftTimeLimitExceeded()

    monkeypatch.setattr(worker.run_syft, "generate_sbom", timeout)
    with pytest.raises(ScanTimeout, match="Scan timed out"):
        worker.scan_repository.run(str(queued_scan))
    assert list(workspace_root().iterdir()) == []
    with Session(engine) as session:
        scan = session.get(Scan, queued_scan)
        assert scan.status == "failed"
        assert scan.error_message == TIMEOUT_MESSAGE


def test_ten_consecutive_worker_scans_leave_no_workspace(mock_scanners, monkeypatch, tmp_path):
    monkeypatch.setenv("SCAN_WORKSPACE_ROOT", str(tmp_path / "workspaces"))
    for _ in range(10):
        result = worker.scan_repository.run(str(uuid4()), "https://github.com/test/repo")
        assert result["status"] == "completed"
        assert list(workspace_root().iterdir()) == []


def test_worker_exception_cleans_workspace(mock_scanners, monkeypatch, tmp_path):
    monkeypatch.setenv("SCAN_WORKSPACE_ROOT", str(tmp_path / "workspaces"))

    def fail(path):
        raise RuntimeError("token=private-test-token")

    monkeypatch.setattr(worker.run_syft, "generate_sbom", fail)
    with pytest.raises(SafeScanFailure, match="Scan failed") as failure:
        worker.scan_repository.run(str(uuid4()), "https://github.com/test/repo")
    assert "private-test-token" not in str(failure.value)
    assert list(workspace_root().iterdir()) == []



def test_worker_persists_vulnerabilities_and_ordered_stages(engine, queued_scan, mock_scanners, monkeypatch):
    advisory = "GHSA-test-" + uuid4().hex
    states = []
    original = worker.update_scan_status

    def track(scan_id, status):
        states.append(status)
        original(scan_id, status)

    def clone(ctx):
        ctx.workspace_path.mkdir(parents=True)
        (ctx.workspace_path / "poetry.lock").touch()

    def match(sbom):
        # The SBOM must already be visible before matching.
        with Session(engine) as session:
            scan = session.get(Scan, queued_scan)
            assert scan.status == "matching"
            assert scan.sbom.raw == sbom
        return [{
            "purl": "pkg:pypi/requests@2.31.0", "name": "requests", "version": "2.31.0",
            "vuln_id": advisory, "aliases": ["CVE-test"], "severity": "Critical",
            "cvss": 9.8, "fixed_in": ["2.32.0"], "fix_state": "fixed",
            "description": "Example advisory", "references": ["https://example.org/advisory"],
        }]

    monkeypatch.setattr(worker, "clone_repo", clone)
    monkeypatch.setattr(worker, "update_scan_status", track)
    monkeypatch.setattr(worker.run_grype, "scan_sbom", match)
    result = worker.scan_repository.run(str(queued_scan))
    assert states == ["cloning", "scanning", "scanning", "scanning", "persisting", "checking_files", "matching", "scoring"]
    assert result["status"] == "completed"
    assert result["summary"]["max_score"] == 9.8
    assert result["summary"]["findings_count"] == 1
    assert result["components"][0]["risk_score"] == 9.8
    assert result["components"][0]["vulnerabilities"][0]["recommended_upgrade"] == "2.32.0"
    with Session(engine) as session:
        scan = session.get(Scan, queued_scan)
        assert scan.status == "completed"
        assert scan.summary == result["summary"]
        component = scan.sbom.components[0]
        assert component.risk_score == 9.8
        assert component.risk_band == "critical"
        assert component.assessment_status == "assessed"
        assert len(component.vulnerability_matches) == 1
        match_row = component.vulnerability_matches[0]
        assert match_row.osv_id == advisory
        assert match_row.fixed_version == "2.32.0"
        assert match_row.vulnerability.cvss_score == 9.8
        assert match_row.vulnerability.details == "Example advisory"
        assert match_row.vulnerability.references == [{"url": "https://example.org/advisory", "type": "ADVISORY"}]
        assert scan.findings[0].kind == "missing_manifest"


@pytest.mark.parametrize("phase", ["check_files", "scan_sbom", "assess_components", "persist_assessment"])
def test_worker_stage_failure_is_sanitized_and_cleans_workspace(
    phase, engine, queued_scan, mock_scanners, monkeypatch, tmp_path
):
    monkeypatch.setenv("SCAN_WORKSPACE_ROOT", str(tmp_path / "workspaces"))

    def fail(*args, **kwargs):
        raise RuntimeError("token=private-test-token")

    module = worker.run_grype if phase == "scan_sbom" else worker
    monkeypatch.setattr(module, phase, fail)
    with pytest.raises(SafeScanFailure, match="Scan failed") as failure:
        worker.scan_repository.run(str(queued_scan))
    assert "private-test-token" not in str(failure.value)
    assert list(workspace_root().iterdir()) == []
    with Session(engine) as session:
        scan = session.get(Scan, queued_scan)
        assert scan.status == "failed"
        assert scan.sbom is not None
        assert scan.summary is None
        assert "private-test-token" not in scan.error_message

class FakeAnalyzer:
    name = "fake"

    def analyze(self, ctx):
        return [Component(name="zlib", type="library", source="makefile", confidence=Confidence.INFERRED)]


class BrokenAnalyzer:
    name = "broken"

    def analyze(self, ctx):
        raise RuntimeError("analyzer crashed")


def test_worker_returns_build_components(mock_scanners, monkeypatch, tmp_path):
    monkeypatch.setenv("SCAN_WORKSPACE_ROOT", str(tmp_path / "workspaces"))
    monkeypatch.setattr(worker, "ANALYZERS", [FakeAnalyzer()])
    result = worker.scan_repository.run(str(uuid4()), "https://github.com/test/repo")
    assert result["status"] == "completed"
    assert [c["name"] for c in result["build_components"]] == ["zlib"]


def test_failing_analyzer_does_not_fail_scan(mock_scanners, monkeypatch, tmp_path):
    monkeypatch.setenv("SCAN_WORKSPACE_ROOT", str(tmp_path / "workspaces"))
    monkeypatch.setattr(worker, "ANALYZERS", [BrokenAnalyzer(), FakeAnalyzer()])
    result = worker.scan_repository.run(str(uuid4()), "https://github.com/test/repo")
    assert result["status"] == "completed"
    assert [c["name"] for c in result["build_components"]] == ["zlib"]   # the next analyzer still ran
    assert list(workspace_root().iterdir()) == []


def flaky_clone(errors):
    """Returns a fake clone_repo that raises the given errors first, then succeeds."""
    calls = []

    def clone(ctx):
        calls.append(1)
        if errors:
            raise errors.pop(0)
        ctx.workspace_path.mkdir(parents=True)
        ctx.commit_sha = "a" * 40

    return clone, calls


def test_network_clone_error_is_retried_once(mock_scanners, monkeypatch, tmp_path):
    monkeypatch.setenv("SCAN_WORKSPACE_ROOT", str(tmp_path / "workspaces"))
    clone, calls = flaky_clone([CloneError("Couldn't reach the service", 503)])
    monkeypatch.setattr(worker, "clone_repo", clone)
    result = worker.scan_repository.run(str(uuid4()), "https://github.com/test/repo")
    assert result["status"] == "completed"
    assert len(calls) == 2


def test_clone_gives_up_after_second_network_error(mock_scanners, monkeypatch, tmp_path):
    monkeypatch.setenv("SCAN_WORKSPACE_ROOT", str(tmp_path / "workspaces"))
    clone, calls = flaky_clone([CloneError("failed", 502), CloneError("failed", 502)])
    monkeypatch.setattr(worker, "clone_repo", clone)
    with pytest.raises(SafeScanFailure, match="Could not clone"):
        worker.scan_repository.run(str(uuid4()), "https://github.com/test/repo")
    assert len(calls) == 2
    assert list(workspace_root().iterdir()) == []


@pytest.mark.parametrize("code, message", [
    (404, "Repository not found"),
    (413, "exceeds the allowed size"),
    (429, "rate limit"),
])
def test_validation_clone_errors_are_not_retried(code, message, mock_scanners, monkeypatch, tmp_path):
    monkeypatch.setenv("SCAN_WORKSPACE_ROOT", str(tmp_path / "workspaces"))
    clone, calls = flaky_clone([CloneError("nope", code)])
    monkeypatch.setattr(worker, "clone_repo", clone)
    with pytest.raises(SafeScanFailure, match=message):
        worker.scan_repository.run(str(uuid4()), "https://github.com/test/repo")
    assert len(calls) == 1

def test_static_build_components_merged_with_cpe():
    sbom = {"components": [{"name": "flask", "type": "library", "purl": "pkg:pypi/flask@3.1.3"}]}
    comps = [
        Component(name="ssl", type="library", source="makefile", confidence="inferred",
                  purl="pkg:generic/openssl",
                  properties=[ComponentProperty(name="cpe", value="cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*")]),
        Component(name="crypto", type="library", source="makefile", confidence="inferred",
                  purl="pkg:generic/openssl"),
    ]
    _merge_components_into_sbom(sbom, comps)
    names = [c["name"] for c in sbom["components"]]
    assert names == ["flask", "ssl"]
    assert sbom["components"][1]["cpe"] == "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*"