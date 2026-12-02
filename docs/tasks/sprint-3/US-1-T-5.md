---
id: US-1-T-5
story: US-1
sprint: 3
assignee: Rachel
estimate_hours: 6
---

# Grype Vulnerability Scanning Integration & Pipeline Cleanup

Grype scans the merged SBOM and matches each package against its vulnerability database. Each package receives a security score based on its Grype findings.

## What to do
- Create `run_grype.py` next to `run_syft.py`.
- `scan_sbom(sbom)` writes the CycloneDX SBOM dict to a temp file, runs `grype sbom:<file> -o json`, and returns a flat list of findings (`purl`, `name`, `version`, `vuln_id`, `aliases`, `severity`, `cvss`, `fixed_in`, `fix_state`, `url`) sorted worst severity first.
- Raise a `GrypeError` if `grype` is missing, times out, exits with an error, or returns invalid JSON. Use a timeout on the subprocess call.
- Call it from the results route / scan worker after `run_syft.generate_sbom` and pass the findings to the template / persistence layer.
- Clean up and consolidate the end-to-end scan pipeline across the repository (API, worker, schemas, and tests).

## Optional
- Install `grype` wherever `syft` is installed (dev setup docs and the worker image) and pin the version. Run `grype db update` at image build so the first scan doesn't stall.
- Make sure C/C++ components in the merged SBOM have a `purl` or `cpe`, since `grype` can't match packages without one.

## Summary
Adds offline unit and worker-integration tests for `app/run_grype.py` (mocking `subprocess.run` with an `autouse` guard so CI needs neither network access nor the `grype` binary) covering report parsing, CVSS/severity sorting, temp-file cleanup, and error handling. Also verifies how `_scan_repository` invokes Grype on the Syft SBOM—including single-retry recovery, `partial` status fallback on persistent failures, and `README.md` setup docs—alongside broader pipeline integration and repository cleanup.

## Acceptance criteria
- CI tests run with no network access and without `grype` installed.
- A fixture SBOM with a known vulnerable dependency produces at least one finding with the right `purl`, `severity`, and fixed version.
- A clean SBOM produces an empty list.
- A missing `grype`, a timeout, a nonzero exit, and invalid JSON each raise `GrypeError`.
- Findings come back sorted worst severity first.
- Vulnerability scanning installation and setup directions are documented in `README.md`.

## Related issue
Closes #38

## How to test it
1. Run `pytest -v tests/test_run_grype.py`