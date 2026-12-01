from uuid import uuid4

import pytest

from app.run_grype import parse_report
from app.services.assessment import (
    assess_components,
    check_files,
    normalize_severity,
    scan_summary,
)


@pytest.mark.parametrize(
    ("finding", "expected"),
    [
        ({"cvss": 9.8, "severity": "Low"}, (9.8, "critical", False)),
        ({"cvss": 0}, (0.0, "none", False)),
        ({"cvss": 3.9}, (3.9, "low", False)),
        ({"cvss": 4.0}, (4.0, "medium", False)),
        ({"cvss": 7.0}, (7.0, "high", False)),
        ({"severity": "MODERATE"}, (5.5, "medium", True)),
        ({"severity": "High"}, (8.0, "high", True)),
        ({"severity": "Critical"}, (9.5, "critical", True)),
        ({"severity": "Low"}, (3.0, "low", True)),
        ({"severity": "Unknown"}, (None, "unknown", False)),
        ({"cvss": float("nan")}, (None, "unknown", False)),
        ({"cvss": 11}, (None, "unknown", False)),
        ({"cvss": True}, (None, "unknown", False)),
    ],
)
def test_normalize_grype_severity(finding, expected):
    assert normalize_severity(finding) == expected


def test_grype_prefers_v3_then_v4():
    report = {"matches": [{"vulnerability": {"id": "GHSA-test", "cvss": [
        {"version": "4.0", "metrics": {"baseScore": 9.8}},
        {"version": "3.1", "metrics": {"baseScore": 7.2}},
        {"version": "3.0", "metrics": {"baseScore": 8.2}},
    ]}, "artifact": {"purl": "pkg:pypi/a@1"}}]}
    assert parse_report(report)[0]["cvss"] == 8.2
    report["matches"][0]["vulnerability"]["cvss"] = [
        {"version": "4.0", "metrics": {"baseScore": 9.8}}
    ]
    assert parse_report(report)[0]["cvss"] == 9.8


def test_assessment_deduplicates_and_distinguishes_unassessed():
    a = {"name": "same", "version": "1", "type": "library", "purl": "pkg:pypi/same@1"}
    b = {**a, "purl": "pkg:npm/same@1"}
    c = {"name": "manual", "type": "library"}
    doc = {"components": [a, a, b, c]}
    finding = {"purl": a["purl"], "vuln_id": "GHSA-test", "cvss": 9.8}
    rows, matches, unmatched = assess_components(doc, [finding, finding])
    assert not unmatched
    assert [r["risk_score"] for r in rows] == [9.8, 0.0, None]
    assert [r["assessment_status"] for r in rows] == ["assessed", "assessed", "not_assessed"]
    assert [r["vuln_count"] for r in rows] == [1, 0, None]
    summary = scan_summary(uuid4(), rows, matches, [])
    assert summary.component_count == 3
    assert summary.assessed_count == 2
    assert summary.vulnerabilities_by_band == {"critical": 1}
    assert summary.max_score == 9.8


def test_unknown_severity_is_not_zero():
    doc = {"components": [{"name": "a", "purl": "pkg:pypi/a@1"}]}
    rows, _, _ = assess_components(doc, [{"purl": "pkg:pypi/a@1", "vuln_id": "CVE-test"}])
    assert rows[0]["risk_score"] is None
    assert rows[0]["risk_band"] == "unknown"
    assert rows[0]["vuln_count"] == 1


def test_partial_never_claims_clean_components():
    doc = {"components": [{"name": "a", "purl": "pkg:pypi/a@1"}]}
    rows, matches, _ = assess_components(doc, [], partial=True)
    assert rows[0]["risk_score"] is None
    assert rows[0]["severity"] == "Not checked"
    assert scan_summary(uuid4(), rows, matches, []).max_score is None


def test_unmapped_advisory_does_not_match_by_name():
    doc = {"components": [{"name": "same", "purl": "pkg:pypi/same@1"}]}
    rows, matches, unmatched = assess_components(doc, [
        {"name": "same", "purl": "pkg:npm/same@1", "vuln_id": "CVE-test", "cvss": 9.8}
    ])
    assert unmatched
    assert not matches[0]
    assert rows[0]["assessment_status"] == "not_assessed"


def test_cpe_match_without_purl():
    cpe = "cpe:2.3:a:test:test:1:*:*:*:*:*:*:*"
    doc = {"components": [{"name": "test", "cpe": cpe}]}
    rows, matches, unmatched = assess_components(doc, [
        {"cpes": [cpe], "vuln_id": "CVE-test", "cvss": 5.5}
    ])
    assert not unmatched
    assert rows[0]["risk_score"] == 5.5
    assert len(matches[0]) == 1


def test_missing_manifest_findings(tmp_path):
    (tmp_path / "poetry.lock").touch()
    child = tmp_path / "nested"
    child.mkdir()
    (child / "package-lock.json").touch()
    (child / "package.json").touch()
    ignored = tmp_path / "node_modules"
    ignored.mkdir()
    (ignored / "Cargo.lock").touch()
    findings = check_files(tmp_path)
    assert len(findings) == 1
    assert findings[0].kind == "missing_manifest"
    assert findings[0].path == "poetry.lock"
    assert "pyproject.toml" in findings[0].message
    assert check_files(tmp_path, max_entries=0)[0].kind == "file_check_truncated"
