"""Tests for the Grype integration: app/run_grype.py and how the scan worker uses it.

Nothing here needs network access or the grype program. Every test that would
start a process replaces subprocess.run, and an autouse guard fails any test
that forgets to, so these tests behave the same on CI as on a laptop.
"""

import copy
import json
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

import pytest

from app import run_grype
from app.run_grype import GrypeError, parse_report, scan_sbom

README = Path(__file__).resolve().parents[1] / "README.md"

REQUIRED_KEYS = {
    "purl", "name", "version", "vuln_id", "aliases",
    "severity", "cvss", "fixed_in", "fix_state", "url",
}


# --- test data -------------------------------------------------------------
# Hand-written, in the shape `grype <sbom> -o json` produces. To use a real
# recording instead, save real output and load it in place of JINJA_REPORT.

def component(name, version, purl):
    return {"name": name, "version": version, "type": "library", "purl": purl}


def sbom_with(*components):
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": list(components)}


def match(name, version, purl, vuln_id, severity, *, fix_versions=(), fix_state="not-fixed", cvss=(), related=()):
    return {
        "vulnerability": {
            "id": vuln_id,
            "dataSource": f"https://example.test/advisories/{vuln_id}",
            "severity": severity,
            "cvss": list(cvss),
            "fix": {"versions": list(fix_versions), "state": fix_state},
        },
        "relatedVulnerabilities": [{"id": other} for other in related],
        "artifact": {"name": name, "version": version, "purl": purl, "type": "python"},
    }


def cvss_entry(version, score):
    return {"version": version, "vector": "-", "metrics": {"baseScore": score}}


VULNERABLE_PURL = "pkg:pypi/jinja2@2.4.1"
VULNERABLE_SBOM = sbom_with(component("jinja2", "2.4.1", VULNERABLE_PURL))
CLEAN_SBOM = sbom_with(component("idna", "3.10", "pkg:pypi/idna@3.10"))

JINJA_MATCH = match(
    "jinja2", "2.4.1", VULNERABLE_PURL, "GHSA-aaaa-bbbb-cccc", "High",
    fix_versions=["2.10.1"], fix_state="fixed",
    cvss=[cvss_entry("3.1", 7.5), cvss_entry("2.0", 5.0)],
    related=["CVE-0000-0001"],
)
JINJA_REPORT = {"matches": [JINJA_MATCH]}


# --- helpers ---------------------------------------------------------------

@pytest.fixture(autouse=True)
def no_real_processes(monkeypatch):
    """CI must not need grype: any test that reaches subprocess.run without its own fake fails."""

    def blocked(*args, **kwargs):
        raise AssertionError("This test started a real process; mock subprocess.run instead")

    monkeypatch.setattr(run_grype.subprocess, "run", blocked)


def install_fake_grype(monkeypatch, *, stdout="", error=None):
    """Replace subprocess.run. Records the command, options and the SBOM file as it was on disk."""
    calls = []

    def fake_run(cmd, **kwargs):
        sbom_file = Path(cmd[1].removeprefix("sbom:"))
        calls.append({
            "cmd": cmd,
            "kwargs": kwargs,
            "sbom_file": sbom_file,
            "sbom_on_disk": json.loads(sbom_file.read_text(encoding="utf-8")),
        })
        if error is not None:
            raise error
        return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr="")

    monkeypatch.setattr(run_grype.subprocess, "run", fake_run)
    return calls


def scan_with_report(monkeypatch, report, sbom=VULNERABLE_SBOM):
    install_fake_grype(monkeypatch, stdout=json.dumps(report))
    return scan_sbom(sbom)


# --- how grype is run ------------------------------------------------------

def test_runs_grype_json_on_a_temp_file_holding_the_sbom(monkeypatch):
    calls = install_fake_grype(monkeypatch, stdout=json.dumps(JINJA_REPORT))

    scan_sbom(VULNERABLE_SBOM)

    call = calls[0]
    assert call["cmd"][0] == "grype"
    assert call["cmd"][1].startswith("sbom:")
    assert call["cmd"][2:] == ["-o", "json"]
    assert call["sbom_on_disk"] == VULNERABLE_SBOM  # the dict was written to the file grype reads
    assert not call["sbom_file"].exists()  # and the temp file is cleaned up


def test_subprocess_call_has_a_timeout(monkeypatch):
    calls = install_fake_grype(monkeypatch, stdout=json.dumps(JINJA_REPORT))

    scan_sbom(VULNERABLE_SBOM)
    scan_sbom(VULNERABLE_SBOM, timeout=7)

    assert calls[0]["kwargs"]["timeout"] == 300
    assert calls[1]["kwargs"]["timeout"] == 7
    assert calls[0]["kwargs"]["check"] is True


# --- findings --------------------------------------------------------------

def test_vulnerable_sbom_gives_a_finding_with_purl_severity_and_fixed_version(monkeypatch):
    findings = scan_with_report(monkeypatch, JINJA_REPORT)

    assert len(findings) >= 1
    finding = findings[0]
    assert REQUIRED_KEYS <= finding.keys()
    assert finding["purl"] == VULNERABLE_PURL
    assert (finding["name"], finding["version"]) == ("jinja2", "2.4.1")
    assert finding["vuln_id"] == "GHSA-aaaa-bbbb-cccc"
    assert finding["aliases"] == ["CVE-0000-0001"]
    assert finding["severity"] == "High"
    assert finding["cvss"] == 7.5
    assert finding["fixed_in"] == ["2.10.1"]
    assert finding["fix_state"] == "fixed"
    assert finding["url"] == "https://example.test/advisories/GHSA-aaaa-bbbb-cccc"
    assert finding["recommended_upgrade"] == "2.10.1"


def test_finding_without_a_fix_has_no_fixed_version_or_upgrade(monkeypatch):
    report = {"matches": [match("left-pad", "1.0.0", "pkg:npm/left-pad@1.0.0", "CVE-0000-0002", "Low")]}

    finding = scan_with_report(monkeypatch, report)[0]

    assert finding["fixed_in"] == []
    assert finding["fix_state"] == "not-fixed"
    assert finding["recommended_upgrade"] is None


def test_clean_sbom_gives_an_empty_list(monkeypatch):
    assert scan_with_report(monkeypatch, {"matches": []}, sbom=CLEAN_SBOM) == []


def test_findings_are_sorted_worst_severity_first(monkeypatch):
    report = {"matches": [
        match("zlib", "1", "pkg:generic/zlib@1", "CVE-0000-0003", "Low"),
        match("openssl", "1", "pkg:generic/openssl@1", "CVE-0000-0001", "Critical"),
        match("bash", "1", "pkg:generic/bash@1", "CVE-0000-0005", "Medium"),
        match("curl", "1", "pkg:generic/curl@1", "CVE-0000-0002", "High"),
        match("tzdata", "1", "pkg:generic/tzdata@1", "CVE-0000-0006", "Negligible"),
        match("foo", "1", "pkg:generic/foo@1", "CVE-0000-0007", "Unknown"),
        match("alpha", "1", "pkg:generic/alpha@1", "CVE-0000-0009", "High"),
    ]}

    findings = scan_with_report(monkeypatch, report)

    assert [f["severity"] for f in findings] == [
        "Critical", "High", "High", "Medium", "Low", "Negligible", "Unknown",
    ]
    # ties keep a stable order: by package name, then advisory id
    assert [f["name"] for f in findings if f["severity"] == "High"] == ["alpha", "curl"]


@pytest.mark.parametrize(
    "entries, expected",
    [
        ([cvss_entry("3.1", 7.5), cvss_entry("2.0", 9.9)], 7.5),   # CVSS 2 is ignored
        ([cvss_entry("3.1", 7.5), cvss_entry("4.0", 9.0)], 7.5),   # 3.x is preferred over 4.x
        ([cvss_entry("3.0", 5.0), cvss_entry("3.1", 8.1)], 8.1),   # highest within 3.x
        ([cvss_entry("4.0", 9.0)], 9.0),                           # 4.x is used when there is no 3.x
        ([cvss_entry("3.1", 11)], None),                           # out-of-range scores are dropped
        ([], None),
    ],
)
def test_cvss_score_choice(monkeypatch, entries, expected):
    report = {"matches": [match("pkg", "1", "pkg:generic/pkg@1", "CVE-0000-0010", "High", cvss=entries)]}

    assert scan_with_report(monkeypatch, report)[0]["cvss"] == expected


def test_match_with_missing_fields_does_not_crash():
    finding = parse_report({"matches": [{}]})[0]

    assert finding["severity"] == "Unknown"
    assert finding["fixed_in"] == []
    assert finding["cvss"] is None


# --- errors ----------------------------------------------------------------

@pytest.mark.parametrize(
    "error, message",
    [
        (FileNotFoundError(), "not installed"),                                              # grype is missing
        (subprocess.TimeoutExpired(cmd="grype", timeout=5), "longer than"),                  # it timed out
        (subprocess.CalledProcessError(2, "grype", stderr="db load failed\n"), "db load failed"),  # nonzero exit
    ],
)
def test_process_failures_raise_grype_error(monkeypatch, error, message):
    install_fake_grype(monkeypatch, error=error)

    with pytest.raises(GrypeError, match=message):
        scan_sbom(VULNERABLE_SBOM)


@pytest.mark.parametrize(
    "stdout, message",
    [
        ("", "no output"),
        ("not json", "valid JSON"),
        ("[]", "invalid report"),                 # valid JSON, wrong shape
        ("{}", "invalid report"),                 # no matches list
        ('{"matches": "oops"}', "invalid report"),
    ],
)
def test_bad_output_raises_grype_error(monkeypatch, stdout, message):
    install_fake_grype(monkeypatch, stdout=stdout)

    with pytest.raises(GrypeError, match=message):
        scan_sbom(VULNERABLE_SBOM)


# --- how the scan worker uses it -------------------------------------------
# The worker runs Syft, then Grype on the Syft SBOM, then scores the findings.
# The patched names mirror tests/test_sandbox_integration.py.

def run_worker(fake_syft, fake_grype):
    from app.workers.celery_app import _scan_repository

    detection = SimpleNamespace(has_c_cpp_sources=False, primary=None, detected=[])
    with (
        patch("app.workers.celery_app.start_scan", return_value="https://github.com/user/repo"),
        patch("app.workers.celery_app.update_scan_status"),
        patch("app.workers.celery_app.persist_scan_results"),
        patch("app.workers.celery_app.persist_assessment"),
        patch("app.workers.celery_app.clone_repo"),
        patch("app.workers.celery_app.detect_build", return_value=detection),
        patch("app.workers.celery_app.check_files", return_value=[]),
        patch("app.workers.celery_app.run_syft.generate_sbom", fake_syft),
        patch("app.workers.celery_app.run_grype.scan_sbom", fake_grype),
    ):
        return _scan_repository(
            SimpleNamespace(update_state=lambda **_: None),
            str(uuid4()),
            repo_url=None,
            upload_dir=None,
            capture_build_deps=False,
            build_limits=None,
        )


def test_worker_runs_grype_on_the_syft_sbom_and_returns_the_findings():
    order, seen = [], []
    findings = parse_report(JINJA_REPORT)

    def fake_syft(_path):
        order.append("syft")
        return copy.deepcopy(VULNERABLE_SBOM)

    def fake_grype(received, *args, **kwargs):
        order.append("grype")
        seen.append(copy.deepcopy(received))
        return copy.deepcopy(findings)

    result = run_worker(fake_syft, fake_grype)

    assert order == ["syft", "grype"]
    assert seen[0] == result["sbom"]  # Grype scanned exactly the SBOM that is returned
    assert result["status"] == "completed"
    assert result["vulns_ok"] is True
    assert [f["vuln_id"] for f in result["findings"]] == ["GHSA-aaaa-bbbb-cccc"]
    assert any(row["name"] == "jinja2" and row["vuln_count"] == 1 for row in result["components"])


def test_worker_retries_grype_once_after_a_failure():
    attempts = []

    def flaky_grype(_sbom, *args, **kwargs):
        attempts.append(1)
        if len(attempts) == 1:
            raise GrypeError("grype failed: temporary")
        return parse_report(JINJA_REPORT)

    result = run_worker(lambda _path: copy.deepcopy(VULNERABLE_SBOM), flaky_grype)

    assert len(attempts) == 2
    assert result["status"] == "completed"
    assert len(result["findings"]) == 1


def test_worker_marks_the_scan_partial_when_grype_keeps_failing():
    def broken_grype(_sbom, *args, **kwargs):
        raise GrypeError("grype failed: database missing")

    result = run_worker(lambda _path: copy.deepcopy(VULNERABLE_SBOM), broken_grype)

    assert result["status"] == "partial"
    assert result["vulns_ok"] is False
    assert result["findings"] == []
    assert result["error_message"]
    assert result["sbom"]["components"]  # the SBOM is still returned


# --- docs ------------------------------------------------------------------

def test_readme_explains_how_to_set_up_grype():
    text = README.read_text(encoding="utf-8").lower()

    assert "grype" in text
    assert "grype --version" in text
    assert "grype db update" in text