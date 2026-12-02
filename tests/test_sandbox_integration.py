from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient

from app.main import app
from app.schemas import BuildResult
from app.services.build_deps import CapturedBuildDeps, LinkedPackage
from app.workers.celery_app import _merge_components_into_sbom, _scan_repository


def _fake_sbom():
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {
                "name": "actions/checkout",
                "version": "v4",
                "type": "library",
                "purl": "pkg:github/actions/checkout@v4",
            }
        ],
    }


def _run_worker(tmp_path, *, capture_build_deps: bool, build_result=None, captured_deps=None):
    scan_id = str(uuid4())
    fake_task = SimpleNamespace(update_state=lambda **_: None)
    detection = SimpleNamespace(has_c_cpp_sources=True, primary="make", detected=[])
    if build_result is not None and captured_deps is not None:
        build_result.captured_deps = captured_deps

    with (
        patch("app.workers.celery_app.start_scan", return_value="https://github.com/redis/hiredis"),
        patch("app.workers.celery_app.update_scan_status"),
        patch("app.workers.celery_app.persist_scan_results"),
        patch("app.workers.celery_app.persist_assessment"),
        patch("app.workers.celery_app.clone_repo"),
        patch("app.workers.celery_app.detect_build", return_value=detection),
        patch("app.workers.celery_app.run_syft.generate_sbom", return_value=_fake_sbom()),
        patch("app.workers.celery_app.run_grype.scan_sbom", return_value=[]),
        patch("app.workers.celery_app.check_files", return_value=[]),
        patch(
            "app.workers.celery_app.run_build", return_value=(build_result),
        ) as mock_build,
    ):
        res = _scan_repository(
            fake_task,
            scan_id,
            repo_url=None,
            upload_dir=None,
            capture_build_deps=capture_build_deps,
            build_limits=None,
        )
    return res, mock_build


def test_unchecked_skips_sandbox_build(tmp_path):
    res, mock_build = _run_worker(tmp_path, capture_build_deps=False)

    mock_build.assert_not_called()
    assert res["component_count"] == 1
    assert res["scan_findings"] == []


def test_checked_merges_captured_deb_components_and_dedupes(tmp_path):
    deps = CapturedBuildDeps(
        linked_packages=[
            LinkedPackage(
                package="libssl3",
                version="3.0.22-1~deb12u2",
                arch="amd64",
                library_path="/lib/x86_64-linux-gnu/libssl.so.3",
            )
        ]
    )
    res, mock_build = _run_worker(
        tmp_path,
        capture_build_deps=True,
        build_result=BuildResult(status="success", exit_code=0),
        captured_deps=deps,
    )

    mock_build.assert_called_once()
    purls = [c.get("purl") for c in res["sbom"]["components"]]
    assert "pkg:deb/debian/libssl3@3.0.22-1~deb12u2?arch=amd64" in purls
    assert res["component_count"] == 2
    assert res["scan_findings"] == []

    # Calling merge again with the same component does not duplicate it
    from app.services.build_deps import normalize_build_deps
    _merge_components_into_sbom(res["sbom"], normalize_build_deps(deps))
    assert len(res["sbom"]["components"]) == 2


def test_failed_or_timed_out_build_keeps_static_sbom_and_warns(tmp_path):
    res, _ = _run_worker(
        tmp_path,
        capture_build_deps=True,
        build_result=BuildResult(status="timeout", exit_code=None, log_tail="Timed out"),
        captured_deps=None,
    )

    assert res["status"] == "completed"
    assert res["component_count"] == 1
    assert any(f["kind"] == "sandbox_build" for f in res["scan_findings"])


def test_api_scan_rejects_invalid_build_limits():
    client = TestClient(app)
    resp = client.post(
        "/api/scan",
        data={
            "url": "https://github.com/redis/hiredis",
            "capture_build_deps": "true",
            "timeout_seconds": "99999",
        },
    )
    assert resp.status_code == 422