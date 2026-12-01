import pytest

from app.run_grype import parse_report, remediation
from app.services.assessment import assess_components


def test_grype_extracts_advisory_details_and_safe_references():
    report = {"matches": [{"artifact": {"name": "demo", "version": "1.0", "purl": "pkg:pypi/demo@1.0"},
        "vulnerability": {"id": "GHSA-test", "description": "Example advisory", "severity": "High",
                          "dataSource": "https://example.org/advisory", "urls": ["https://example.org/advisory", "javascript:alert(1)", "https://example.org/reference"],
                          "fix": {"state": "fixed", "versions": ["2.0", "2.0", "", None]}},
        "relatedVulnerabilities": [{"id": "CVE-test"}]}]}
    finding = parse_report(report)[0]
    assert finding["description"] == "Example advisory"
    assert finding["references"] == ["https://example.org/advisory", "https://example.org/reference"]
    assert finding["aliases"] == ["CVE-test"]
    assert finding["fixed_in"] == ["2.0"]
    assert finding["recommended_upgrade"] == "2.0"


@pytest.mark.parametrize(("state", "versions", "expected"), [
    ("fixed", ["2.0"], "2.0"),
    ("fixed", ["2.0", "1.5"], None),
    ("fixed", ["1.0"], None),
    ("fixed", [], None),
    ("not-fixed", [], None),
    ("wont-fix", [], None),
    ("unknown", ["2.0"], None),
    (None, None, None),
])
def test_remediation_does_not_guess_upgrade(state, versions, expected):
    result = remediation({"version": "1.0", "fix_state": state, "fixed_in": versions})
    assert result["recommended_upgrade"] == expected
    assert result["remediation_message"]


def test_component_details_use_exact_matches_not_names():
    sbom = {"components": [{"name": "demo", "purl": "pkg:pypi/demo@1.0"},
                           {"name": "demo", "purl": "pkg:npm/demo@1.0"}]}
    finding = {"vuln_id": "CVE-test", "purl": "pkg:pypi/demo@1.0", "version": "1.0",
               "cvss": 8.0, "fix_state": "fixed", "fixed_in": ["2.0"]}
    rows, _, _ = assess_components(sbom, [finding, finding])
    assert len(rows[0]["vulnerabilities"]) == 1
    assert rows[0]["vulnerabilities"][0]["recommended_upgrade"] == "2.0"
    assert rows[1]["vulnerabilities"] == []
    partial, _, _ = assess_components(sbom, [finding], partial=True)
    assert all(not row["vulnerabilities"] for row in partial)
