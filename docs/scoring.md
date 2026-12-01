# Grype assessment policy (issues #42, #45 and #50)

The current application uses Grype rather than the originally proposed OSV
matcher. This is a proposed adaptation of the issue requirements, not an
implementation of the OSV API or an independent CVSS-vector calculator.

## Scoring

Use Grype's highest valid numeric CVSS v3.x base score first, then v4.x.
If neither is available, use the severity-label estimates below. A missing
or unsupported severity (including Negligible without a numeric CVSS) is
unknown, not zero. The estimates are flagged in the task response and the
component assessment reason. No EPSS weighting is applied.

| Band | Numeric range | Label fallback |
| --- | --- | --- |
| none | 0 | No estimated value |
| low | >0 to <4 | LOW: 3.0 |
| medium | 4 to <7 | MEDIUM/MODERATE: 5.5 |
| high | 7 to <9 | HIGH: 8.0 |
| critical | 9 to 10 | CRITICAL: 9.5 |
| unknown | null | null |

The component score is the highest known associated advisory score, not a
probability or a guarantee of safety. If some advisories lack scores, the
known maximum is a lower bound; if all lack scores, use null/unknown. A
component with an identifier and no matches after a successful Grype report
receives zero/none; this means no matches found, not proven safe. Components
with no PURL/CPE or an unavailable assessment remain not_assessed with null
score and band. Match exact PURLs first, then exact CPEs for findings without
PURLs; never match merely by name and version across ecosystems. Unmapped
matches produce a warning and suppress negative assessments. This exact
matching deliberately does not yet canonicalize equivalent PURL variants.

The database's existing `osv_id` column is reused for Grype advisory IDs.
The global advisory cache is updated by ID; historical component scores and
scan summaries are snapshots, while global advisory metadata may change.
A single fixed version is stored on the association when unambiguous;
all Grype fixed versions remain in the task result. Multiple package-specific
fix versions are not merged into a misleading global recommendation.

## File findings

Issue #45 has no written acceptance criteria. The initial detector reports
lockfiles lacking a corresponding regular manifest in the same directory:
package-lock.json/npm-shrinkwrap.json, Pipfile.lock, poetry.lock, Cargo.lock,
and go.sum. These are low-severity inspection hints, not proof of broken
builds; workspace layouts can legitimately differ. Inspection is bounded,
skips generated/vendor directories, does not follow symlinks and executes
no repository code. It does not resolve imports or perform build analysis.

## Pipeline

Persist the original CycloneDX SBOM and deduplicated components before
checking_files, matching and scoring. Retry non-timeout Grype errors once;
a second failure yields partial with the saved SBOM and file findings.
Timeouts and other stage failures yield failed and clean the workspace.
Persist scores, associations, findings, and a JSONB ScanSummary in a final
transaction before returning completed/partial. The summary counts component
advisory associations (not distinct global advisory IDs) by severity band.
The `/scans/{scan_id}` response and the existing Celery result include summary.
Uploads return the same assessment result but remain non-database-backed,
consistent with the existing upload workflow. The legacy synchronous HTML
route is not changed to use these new assessment stages.

The original Analyzer protocol reference in #50 points to #18 (shallow
cloning), which contains no such contract. This patch uses separate functions
for file inspection, matching and scoring instead of inventing an unreviewed
protocol. The OSV-specific acceptance fixtures and full build dependency
analysis remain outside this patch.
