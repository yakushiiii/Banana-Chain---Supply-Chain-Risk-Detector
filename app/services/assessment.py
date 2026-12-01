"""Grype-based assessment; preserve uncertainty rather than inventing scores."""

import os
from collections import Counter, defaultdict
from pathlib import Path

from app.run_grype import remediation
from app.schemas.vulnerability import Finding, ScanSummary

ESTIMATES = {"low": 3.0, "medium": 5.5, "moderate": 5.5, "high": 8.0, "critical": 9.5}
RANK = {"none": -1, "unknown": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
MANIFESTS = {
    "package-lock.json": ("package.json", "npm"),
    "npm-shrinkwrap.json": ("package.json", "npm"),
    "Pipfile.lock": ("Pipfile", "python"),
    "poetry.lock": ("pyproject.toml", "python"),
    "Cargo.lock": ("Cargo.toml", "cargo"),
    "go.sum": ("go.mod", "go"),
}


def unique_components(sbom):
    """Mirror the existing database's non-null PURL uniqueness rule."""
    seen = set()
    for component in sbom.get("components", []):
        purl = component.get("purl")
        if purl in seen:
            continue
        if purl:
            seen.add(purl)
        yield component


def severity_band(score):
    if score is None:
        return "unknown"
    if score == 0:
        return "none"
    if score < 4:
        return "low"
    if score < 7:
        return "medium"
    if score < 9:
        return "high"
    return "critical"


def normalize_severity(finding):
    score = finding.get("cvss")
    if isinstance(score, (int, float)) and not isinstance(score, bool) and 0 <= score <= 10:
        return float(score), severity_band(score), False
    label = str(finding.get("severity") or "").lower()
    score = ESTIMATES.get(label)
    return score, severity_band(score), score is not None


def check_files(root: Path, *, max_entries=50000):
    """Detect orphaned lockfiles, without following symlinks or executing code."""
    results = []
    entries = 0
    for directory, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in {".git", "node_modules", ".venv", "vendor"})
        entries += len(dirs) + len(files)
        if entries > max_entries:
            results.append(Finding(kind="file_check_truncated", severity="unknown",
                                   message="Manifest inspection reached its file limit."))
            break
        for lockfile in sorted(set(files) & MANIFESTS.keys()):
            manifest, ecosystem = MANIFESTS[lockfile]
            path = Path(directory) / lockfile
            if path.is_symlink():
                continue
            expected = path.with_name(manifest)
            if expected.is_symlink() or not expected.is_file():
                results.append(Finding(
                    kind="missing_manifest", ecosystem=ecosystem,
                    path=path.relative_to(root).as_posix(), severity="low",
                    message=f"{lockfile} has no regular {manifest} in the same directory; verify the project layout.",
                ))
    return results


def assess_components(sbom, findings, *, partial=False):
    """Return existing GUI row fields plus scoring metadata and exact matches."""
    components = list(unique_components(sbom))
    by_purl = defaultdict(list)
    by_cpe = defaultdict(list)
    for i, component in enumerate(components):
        if component.get("purl"):
            by_purl[component["purl"]].append(i)
        if component.get("cpe"):
            by_cpe[component["cpe"]].append(i)
    matches = defaultdict(dict)
    unmatched = False
    for finding in findings:
        ids = by_purl.get(finding.get("purl"), [])
        if not ids and not finding.get("purl"):
            ids = sorted({i for cpe in (finding.get("cpes") or []) for i in by_cpe.get(cpe, [])})
        advisory_id = finding.get("vuln_id")
        if not ids or not isinstance(advisory_id, str) or not advisory_id or len(advisory_id) > 255:
            unmatched = True
            continue
        score, band, estimated = normalize_severity(finding)
        normalized = {**finding, **remediation(finding), "cvss": score, "severity_band": band, "estimated": estimated,
                      "normalized_cvss": score, "cvss_estimated": estimated}
        for i in ids:
            old = matches[i].get(advisory_id)
            if old is None or (score if score is not None else -1) > (old["cvss"] if old["cvss"] is not None else -1):
                matches[i][advisory_id] = normalized
    rows = []
    associations = []
    for i, component in enumerate(components):
        matched = list(matches[i].values())
        # An unmapped Grype match makes negative results unreliable. Keep positive
        # matches, but do not claim that other components are clear.
        assessed = not partial and (bool(matched) or (
            not unmatched and bool(component.get("purl") or component.get("cpe"))
        ))
        scores = [f["cvss"] for f in matched if f["cvss"] is not None]
        score = (max(scores) if scores else None) if matched else 0.0
        band = severity_band(score) if assessed else None
        reason = None
        if not assessed:
            score = None
            reason = ("Scanner unavailable" if partial else
                      "Unmapped vulnerability match" if unmatched else "No PURL or CPE")
        elif any(f["cvss"] is None for f in matched):
            reason = "One or more advisories have unknown severity"
        elif any(f["estimated"] for f in matched):
            reason = "Includes estimated CVSS severity"
        rows.append({
            "name": component.get("name"), "version": component.get("version"),
            "type": component.get("type"), "purl": component.get("purl"),
            "vuln_count": len(matched) if assessed else None,
            "severity": band.title() if band else "Not checked",
            "rank": RANK[band] if band else -2,
            "risk_score": score, "risk_band": band,
            "assessment_status": "assessed" if assessed else "not_assessed",
            "assessment_reason": reason,
            "risk_score_estimated": any(f["estimated"] for f in matched) if assessed else False,
            "vulnerabilities": matched if assessed else [],
        })
        associations.append(matched if assessed else [])
    return rows, associations, unmatched


def scan_summary(scan_id, rows, associations, file_findings):
    counts = Counter(f["severity_band"] for matches in associations for f in matches)
    assessed = sum(row["assessment_status"] == "assessed" for row in rows)
    scores = [row["risk_score"] for row in rows if row["risk_score"] is not None]
    return ScanSummary(
        scan_id=scan_id, component_count=len(rows), assessed_count=assessed,
        not_assessed_count=len(rows) - assessed, vulnerabilities_by_band=dict(counts),
        max_score=max(scores, default=None), findings_count=len(file_findings),
    )
