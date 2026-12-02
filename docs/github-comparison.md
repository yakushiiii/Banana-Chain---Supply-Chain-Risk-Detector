# Banana Chain vs GitHub (Dependency graph and Dependabot)

Issue #104. This compares what GitHub's Dependency graph and Dependabot alerts report for the test repos in `docs/comparison.md` with what Banana Chain reports.

**Run by:** Samuel Renteria  **Date:** 2026-12-01 / 2026-12-02
**Banana Chain:** Syft 1.54.1 + Grype <run `grype --version`>, Grype DB <run `grype db status`>
**GitHub:** SBOM export from Insights > Dependency graph, and Security > Dependabot

## Summary

- **Dependencies:** GitHub and Banana Chain find the same packages. Every difference in the counts is explained by files, the root package, duplicate GitHub Actions, or how GitHub writes action versions.
- **Vulnerabilities:** For `js-app` and `py-app`, Banana Chain and Dependabot found the same number of vulnerabilities with the same severity breakdown (4 and 7). For `go-app`, Banana Chain found 3 and Dependabot 1. `empty-repo` had none on both sides. Overall 14 findings vs 12 alerts (see section 4).
- **Timing:** Dependabot showed 0 alerts at first on the new fixtures repo. All 12 alerts appeared about 45 minutes after the Dependency graph first listed the packages.

## 1. Test repos and setup

| Repo | Banana Chain scanned | GitHub scanned |
|---|---|---|
| js-app, py-app, go-app, empty-repo | `tests/fixtures/repos/` | Throwaway public repo `samuelrenteria2005/banana-chain-gh-fixtures`, one folder per fixture |
| flask | Pinned tag 3.1.3 for vulnerabilities; latest default branch for the component comparison | Upstream `pallets/flask`, latest default branch (2026-12-02) |
| gin | Pinned tag v1.12.0 for vulnerabilities; latest default branch for the component comparison | Upstream `gin-gonic/gin`, latest default branch (2026-12-02) |

Setup on the fixtures repo: Dependency graph and Dependabot alerts turned on in Settings > Advanced Security. Dependabot security updates and version updates left off. `empty-repo` has only a `.gitkeep`.

Limits:
- Dependabot alerts on `pallets/flask` and `gin-gonic/gin` are only visible to people with access to those repos, so the alert column for them is empty.
- Banana Chain's vulnerability counts for Flask and Gin come from the pinned tags (`python scripts/run_comparison.py --real`), while the component comparison for them uses the latest default branch. They are different commits, so don't compare the two columns across rows.

## 2. Results

| Repo | Banana Chain components | GitHub dependencies | Banana Chain vulns (C / H / M / L) | GitHub Dependabot alerts (C / H / M / L) |
|---|---|---|---|---|
| js-app | 54 (53 libraries + 1 file) | 52 | 4 (0 / 2 / 2 / 0) | 4 (0 / 2 / 2 / 0) |
| py-app | 6 (5 libraries + 1 file) | 5 | 7 (1 / 4 / 2 / 0) | 7 (1 / 4 / 2 / 0) |
| go-app | 4 (3 libraries + 1 file) | 3 | 3 (0 / 3 / 0 / 0) | 1 (0 / 1 / 0 / 0) |
| empty-repo | 0 | 0 | 0 (0 / 0 / 0 / 0) | 0 |
| flask (latest, 2026-12-02) | 116 (109 libraries + 7 files) | 115 | 82 (5 / 25 / 43 / 9), pinned 3.1.3 | not visible |
| gin (latest, 2026-12-02) | 47 (42 libraries + 5 files) | 42 | 37 (9 / 15 / 11 / 1, 1 unknown), pinned v1.12.0 | not visible |

Alerts are open alerts (0 closed), read on 2026-12-01 at about 11 pm. GitHub calls the Medium level "Moderate". The flask and gin cells are explained in section 1 (Limits).

Banana Chain fixture numbers are from `python scripts/run_comparison.py` (Negligible and Unknown were 0 for all four fixtures). On the pinned tags that script reports 145 components for Flask and 54 for Gin before the app's one-component-per-PURL rule (138 and 50 in `docs/syft-comparison.md`).

## 3. Dependencies: differences and likely cause

I compared GitHub's SBOM export with Banana Chain's Syft output package by package (ecosystem, name, version).

| Repo | Mismatch | Likely cause |
|---|---|---|
| js-app | All 52 npm packages match. Banana Chain also lists the root package `json-test-app@1.0.0` and `package-lock.json` as a file | Syft lists the project itself and the files it read. GitHub treats the repo as the root and lists only dependencies |
| py-app | All 5 packages match (GitHub writes names in lowercase). Banana Chain also lists `requirements.txt` as a file | Same pinned `requirements.txt` |
| go-app | All 3 modules match. Banana Chain's 4th entry is `go.mod` | Syft 1.54.1 (the app's version) does not list the main module `go-app`. Syft 1.55.0, used for the sample files in `tests/fixtures/`, does, which would make it 5 |
| empty-repo | Both report 0 | No manifests |
| gin | All 32 Go modules match | Both read `go.mod` / `go.sum` |
| gin | The 9 GitHub Actions match by name, but GitHub shows a version range (`7.*.*`) and Banana Chain shows the tag (`v7`) | GitHub reports the range from the workflow tag |
| gin | Banana Chain has 51 components in the raw SBOM, 47 after duplicates. GitHub has 42 | 4 duplicate actions are dropped by the app's one-per-PURL rule. The 5 `file` entries are not packages, so GitHub does not list them |
| flask | 100 PyPI packages match exactly | Both read the lockfile |
| flask | GitHub has 4 extra PyPI entries with no version (`celery`, `flask`, `flit-core`, `pytest`) | Unconfirmed. Probably unpinned entries in a manifest. Check the Dependency graph page, where each row shows its source file |
| flask | The 9 GitHub Actions match by name. GitHub shows a commit SHA and Banana Chain shows the version tag (e.g. `v7.0.1`) | Flask pins actions by SHA with a version comment. GitHub keeps the SHA, Syft uses the comment |
| flask | Banana Chain has 124 components in the raw SBOM, 116 after duplicates. GitHub has 115 | 8 duplicate actions are dropped, and 7 `file` entries are not listed by GitHub |

Lockfile vs manifest: both tools picked up `package-lock.json` for `js-app` and the pinned `requirements.txt` for `py-app`, so there was no case here where one tool found a package from a lockfile that the other missed. GitHub's alerts name the file each package came from (`package-lock.json`, `requirements.txt`, `go.mod`). `py-app` has no lockfile, so neither lists transitive Python packages.

## 4. Vulnerabilities and alerts

GitHub's Dependabot page for `banana-chain-gh-fixtures` shows **12 open and 0 closed alerts**, all marked Direct. They were found in `js-app/package-lock.json`, `py-app/requirements.txt` and `go-app/go.mod`.

**Timing.** The first check, at about 10:30 pm, showed 0 alerts with Dependabot alerts already switched on, and one extra commit had been pushed. All 12 alerts were then opened at the same time, about 10:58 pm, which is about 45 minutes after the Dependency graph first listed the packages (SBOM export at about 10:11 pm). The reason for the delay is not known.

### Alerts by fixture

| Fixture | Banana Chain (C / H / M / L) | GitHub (C / H / M / L) | Match |
|---|---|---|---|
| js-app | 4 (0 / 2 / 2 / 0) | 4 (0 / 2 / 2 / 0) | Same count and severities |
| py-app | 7 (1 / 4 / 2 / 0) | 7 (1 / 4 / 2 / 0) | Same count and severities |
| go-app | 3 (0 / 3 / 0 / 0) | 1 (0 / 1 / 0 / 0) | Banana Chain has 2 more |
| empty-repo | 0 | 0 | Same |
| Total | 14 | 12 | |

The 12 GitHub alerts:

| # | Package | Fixture | Severity |
|---|---|---|---|
| 6 | PyYAML | py-app | Critical |
| 8, 9, 10, 11 | urllib3 (4 alerts) | py-app | High |
| 12 | urllib3 | py-app | Moderate |
| 7 | requests | py-app | Moderate |
| 2, 5 | lodash (2 alerts) | js-app | High |
| 3, 4 | lodash (2 alerts) | js-app | Moderate |
| 1 | golang.org/x/text | go-app | High |

Advisory IDs (GHSA / CVE) were not captured. Open each alert and add them if the team wants a per-advisory comparison.

### Known-vulnerable packages

| Package | Banana Chain | GitHub |
|---|---|---|
| `lodash@4.17.20` (js-app) | See note below | Flagged, 4 alerts |
| `requests`, `urllib3`, `PyYAML` (py-app) | See note below | All three flagged (1 + 5 + 1 alerts) |
| `golang.org/x/text@v0.3.7` (go-app) | See note below | Flagged, 1 alert |

Note: Banana Chain's per-package results were not recorded, only totals. The py-app total of 7 is consistent with 1 + 5 + 1, which is what the fixtures README expects. To print the package names for a fixture, run from the project root:

```bash
python -c "import sys; sys.path.insert(0,'scripts'); from pathlib import Path; import run_comparison as r; print(r.run_pipeline(Path('tests/fixtures/repos/py-app'), 1)['packages_with_vulns'])"
```

### Mismatch: go-app (3 vs 1)

Both tools flag `golang.org/x/text@v0.3.7`, but Banana Chain reports 3 findings and GitHub 1 alert. **Likely cause (unconfirmed):** Banana Chain counts one finding per package and vulnerability ID, so the same issue listed under more than one ID (for example a CVE and a GitHub or Go advisory ID) counts more than once. GitHub shows one alert per advisory. To confirm, print the 3 IDs Banana Chain reports for `go-app` and compare them with the GitHub alert.

### Advisory source

Dependabot alerts use the GitHub Advisory Database (reviewed advisories). Banana Chain's findings come from Grype's database, which merges several sources including GitHub advisories and NVD. For `js-app` and `py-app` the two agreed on count and severity, so the sources did not cause a visible difference there. Note that `README.md` says Banana Chain checks against OSV, but the app uses Grype.

## 5. Other differences

| | Banana Chain | GitHub |
|---|---|---|
| Detects from | Syft: lockfiles, manifests and files in the repo | Manifests and lockfiles of supported ecosystems, default branch only |
| Input | Public GitHub URL or uploaded files | Repo must be on GitHub (push needed) |
| Advisory source | Grype database | GitHub Advisory Database |
| Who sees alerts | Whoever runs the scan | People with access to the repo |
| Time to first results | About 5 seconds per fixture in `run_comparison.py` (Syft + Grype, DB already downloaded) | On a new repo, alerts appeared about 45 minutes after the Dependency graph first listed the packages |
| SBOM export | CycloneDX from the app | SPDX from the Dependency graph page |
| Files in the count | Yes (`file` entries) | No |
| Duplicates | One per PURL in the app, all kept in the raw SBOM | One entry per package version |
| Setup | Docker Compose, or Syft + Grype installed | None, but alerts must be enabled per repo |