# Vulnerability remediation (Grype)

The existing asynchronous scan response now returns descriptions, advisory URLs,
reported fixed versions, fix status and a remediation message when available from
Grype. Component rows also contain their deduplicated matched advisories, using
the assessment pipeline's PURL/CPE matches rather than package-name guesses.
Expand **View details** in the component table or **View remediation** in the
raw advisory table. Older responses without these fields remain supported.

## Upgrade policy

A single distinct fixed version is an upgrade candidate only if Grype explicitly
reports `fixed`, the installed version is known and the reported version differs
from it. This is not a guarantee that the version is newer, compatible, or fixes
all advisories. Multiple fixed versions may refer to different release branches:
show all reported versions instead of ordering unrelated version schemes or
choosing arbitrarily. For unknown, not-fixed or wont-fix states, explain the
limitation without inventing a target. Review the advisory and rescan after changes.
Descriptions and advisory references are cached when available; package-specific
fixes stay in scan results and the existing single-fix association column.
No new migration is required. This is Grype-based, not an OSV detail endpoint.

## Validation

- `python -m pytest tests/test_remediation.py tests/test_scan_worker.py -q`
- From `frontend`: `node --experimental-strip-types --test tests/*.test.mjs`
- Scan a vulnerable repository and expand its component details; compare the
  advisory ID, CVSS, reported versions and candidate with Grype output.
