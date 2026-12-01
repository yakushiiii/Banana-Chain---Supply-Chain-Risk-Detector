"""Checks the comparison setup: docs/comparison.md is complete and
scripts/run_comparison.py runs the pipeline on the fixture repos.

Task US-102-T-1.
"""

import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import run_comparison

from app import run_grype

DOC = ROOT / "docs" / "comparison.md"

needs_syft = pytest.mark.skipif(not shutil.which("syft"), reason="syft not installed")
needs_syft_and_grype = pytest.mark.skipif(
    not (shutil.which("syft") and shutil.which("grype")),
    reason="syft and grype not installed",
)


def test_us_102_t_1_doc_lists_fixtures_and_real_repos():
    text = DOC.read_text(encoding="utf-8")
    for name in run_comparison.FIXTURE_NAMES:
        assert f"`{name}`" in text
    assert "pallets/flask" in text
    assert "gin-gonic/gin" in text
    # the doc and the script must pin the same commits
    for _, tag, commit in run_comparison.REAL_REPOS.values():
        assert tag in text
        assert commit in text


def test_us_102_t_1_doc_lists_all_criteria():
    text = DOC.read_text(encoding="utf-8").lower()
    for criterion in [
        "components found",
        "vulnerabilities found",
        "severity data",
        "speed",
        "setup effort",
    ]:
        assert criterion in text


def test_us_102_t_1_doc_has_reproduce_steps():
    text = DOC.read_text(encoding="utf-8")
    assert "python scripts/run_comparison.py" in text
    assert "grype db update" in text


def test_us_102_t_1_count_components_treats_missing_key_as_zero():
    assert run_comparison.count_components({}) == 0
    assert run_comparison.count_components({"components": [{}, {}]}) == 2


def test_us_102_t_1_count_severities_counts_each_level_and_unknowns():
    findings = [
        {"severity": "Critical"},
        {"severity": "High"},
        {"severity": "High"},
        {"severity": "Negligible"},
        {"severity": "Weird"},
        {},
    ]
    counts = run_comparison.count_severities(findings)
    assert counts["Critical"] == 1
    assert counts["High"] == 2
    assert counts["Negligible"] == 1
    assert counts["Unknown"] == 2
    assert counts["Medium"] == 0


@needs_syft
def test_us_102_t_1_pipeline_reports_counts_from_syft_and_grype(monkeypatch):
    findings = [
        {"name": "PyYAML", "severity": "High"},
        {"name": "requests", "severity": "Medium"},
    ]
    monkeypatch.setattr(run_grype, "scan_sbom", lambda sbom: findings)
    result = run_comparison.run_pipeline(run_comparison.FIXTURES / "py-app", runs=1)
    assert result["components"] > 0
    assert result["vulns"] == 2
    assert result["severities"]["High"] == 1
    assert result["packages_with_vulns"] == ["PyYAML", "requests"]


@needs_syft_and_grype
def test_us_102_t_1_runs_on_empty_repo_with_zero_results():
    result = run_comparison.run_pipeline(run_comparison.FIXTURES / "empty-repo", runs=1)
    assert result["components"] == 0
    assert result["vulns"] == 0


@needs_syft_and_grype
def test_us_102_t_1_finds_known_vulnerable_packages_in_py_app():
    result = run_comparison.run_pipeline(run_comparison.FIXTURES / "py-app", runs=1)
    found = {n.lower() for n in result["packages_with_vulns"]}
    assert {"requests", "urllib3", "pyyaml"} <= found


@needs_syft_and_grype
def test_us_102_t_1_script_prints_a_row_for_every_fixture(capsys):
    assert run_comparison.main(["--runs", "1"]) == 0
    out = capsys.readouterr().out
    for name in run_comparison.FIXTURE_NAMES:
        assert f"| {name} | Banana Chain |" in out