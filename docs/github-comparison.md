# Banana Chain vs GitHub (Dependency graph and Dependabot)

Issue #104. This compares what GitHub's Dependency graph and Dependabot alerts report for the test repos in `docs/comparison.md` with what Banana Chain reports.

**Run by:** Samuel Renteria  **Date:** 2026-12-01
**Banana Chain:** Syft 1.54.1 + Grype <run `grype --version`>, Grype DB <run `grype db status`>
**GitHub:** SBOM export from Insights > Dependency graph, and Security > Dependabot

## Summary

- **Dependencies:** GitHub and Banana Chain find the same packages. Every difference in the counts is explained by files, the root package, duplicate GitHub Actions, or how GitHub writes action versions.
- **Vulnerabilities:** Banana Chain found vulnerabilities in every fixture except `empty-repo`. GitHub's Dependabot showed **0 open / 0 closed alerts** on the fixtures repo when checked (see section 4). This is not confirmed as a final result and the cause is not known.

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

| Repo | Banana Chain components | GitHub dependencies | Banana Chain vulns (C / H / M / L) | GitHub Dependabot alerts |
|---|---|---|---|---|
| js-app | 54 (53 libraries + 1 file) | 52 | 4 (0 / 2 / 2 / 0) | 0 open / 0 closed * |
| py-app | 6 (5 libraries + 1 file) | 5 | 7 (1 / 4 / 2 / 0) | 0 open / 0 closed * |
| go-app | 4 (3 libraries + 1 file) | 3 | 3 (0 / 3 / 0 / 0) | 0 open / 0 closed * |
| empty-repo | 0 | 0 | 0 (0 / 0 / 0 / 0) | 0 open / 0 closed * |
| flask (latest, 2026-12-02) | 116 (109 libraries + 7 files) | 115 | 82 (5 / 25 / 43 / 9), pinned 3.1.3 | not visible |
| gin (latest, 2026-12-02) | 47 (42 libraries + 5 files) | 42 | 37 (9 / 15 / 11 / 1, 1 unknown), pinned v1.12.0 | not visible |

\* Read on 2026-12-01 in the evening. See section 4.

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

Lockfile vs manifest: both tools picked up `package-lock.json` for `js-app` and the pinned `requirements.txt` for `py-app`, so there was no case here where one tool found a package from a lockfile that the other missed. `py-app` has no lockfile, so neither lists transitive Python packages.

## 4. Vulnerabilities and alerts

Banana Chain found vulnerabilities in `js-app` (4), `py-app` (7) and `go-app` (3). The vulnerable packages listed in `tests/fixtures/README.md` are `lodash@4.17.20`, `requests`, `urllib3`, `PyYAML` and `golang.org/x/text@v0.3.7`.

GitHub's Dependabot page for `banana-chain-gh-fixtures` showed **0 open and 0 closed alerts**, even though:
- Dependency graph and Dependabot alerts were both switched on in Settings.
- The graph lists the packages (the SBOM export contains `lodash 4.17.20`, `PyYAML 5.3.1`, `requests 2.32.5`, `urllib3 2.6.3` and `golang.org/x/text 0.3.7`).
- A commit was pushed after enabling alerts.

**Status: unresolved.** The cause is not known. Possible reasons are a delay in alert generation on a new repo, or GitHub not matching these versions to an advisory. Neither is confirmed. If alerts appear later, fill in the table in section 2 and list which known-vulnerable packages GitHub flagged:

| Package | Banana Chain | GitHub |
|---|---|---|
| `lodash@4.17.20` (js-app) | | |
| `requests`, `urllib3`, `PyYAML` (py-app) | | |
| `golang.org/x/text@v0.3.7` (go-app) | | |

To fill in Banana Chain's column, print `packages_with_vulns` from `run_pipeline` in `scripts/run_comparison.py` for each fixture.

**Advisory source, as a likely cause for any difference:** Dependabot alerts use the GitHub Advisory Database (reviewed advisories). Banana Chain's findings come from Grype's database, which merges several sources including GitHub advisories and NVD, so Banana Chain can report more findings or different advisory IDs for the same package. Note that `README.md` says Banana Chain checks against OSV, but the app uses Grype.

## 5. Other differences

| | Banana Chain | GitHub |
|---|---|---|
| Detects from | Syft: lockfiles, manifests and files in the repo | Manifests and lockfiles of supported ecosystems, default branch only |
| Input | Public GitHub URL or uploaded files | Repo must be on GitHub (push needed) |
| Advisory source | Grype database | GitHub Advisory Database |
| Who sees alerts | Whoever runs the scan | People with access to the repo |
| SBOM export | CycloneDX from the app | SPDX from the Dependency graph page |
| Files in the count | Yes (`file` entries) | No |
| Duplicates | One per PURL in the app, all kept in the raw SBOM | One entry per package version |
| Setup | Docker Compose, or Syft + Grype installed | None, but alerts must be enabled per repo |