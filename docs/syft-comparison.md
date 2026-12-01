# Banana Chain vs Syft: component counts

Banana Chain uses Syft to build its SBOM, so the two should find the same components. This page records the counts for each test repo from `docs/comparison.md` and explains the differences.

**Syft version:** 1.54.1 for both sides (the version in `docker/app/Dockerfile`). Other Syft versions can give different counts.

## Component counts

"Syft" is `syft dir:<repo> -o cyclonedx-json` run directly. "Banana Chain" is the app's Syft step followed by its one-component-per-PURL rule (`unique_components` in `app/services/assessment.py`), which is the list the app saves and shows. Numbers in brackets are libraries / files.

| Repo | Syft total (libraries / files) | Banana Chain total (libraries / files) | Dropped duplicates |
|---|---|---|---|
| js-app | 54 (53 / 1) | 54 (53 / 1) | 0 |
| py-app | 6 (5 / 1) | 6 (5 / 1) | 0 |
| go-app | 4 (3 / 1) | 4 (3 / 1) | 0 |
| empty-repo | 0 (0 / 0) | 0 (0 / 0) | 0 |
| flask (3.1.3) | 145 (139 / 6) | 138 (132 / 6) | 7 |
| gin (v1.12.0) | 54 (49 / 5) | 50 (45 / 5) | 4 |

## Differences

The fixtures match exactly. Flask and Gin differ because Banana Chain keeps one component per package URL (PURL), as its database requires, and Syft lists every place a package is found.

- **Flask:** 7 entries are dropped, all GitHub Actions used by more than one workflow file: `actions/cache` v5.0.2, `actions/checkout` v6.0.2 (twice), `actions/setup-python` v6.2.0 (twice) and `astral-sh/setup-uv` v7.2.0 (twice).
- **Gin:** 4 entries are dropped, also GitHub Actions: `actions/checkout` v6 (three times) and `actions/setup-go` v6.
- **File entries are kept.** Syft also lists files such as workflow files and lockfiles. They have no PURL, so the app keeps all of them. The app shows them as "Not assessed", because they are not packages, and they are included in its total.
- **Same Syft output on both sides.** The app's own Syft step gives the same raw component count as Syft run directly for every repo, so every difference above comes from the duplicate rule.

The app showed 116 components for Flask's default branch on 2026-12-01 (109 libraries and 7 files). That is a different commit from the pinned tag, so it is not in the table. The same rule gives the same result there: a Syft SBOM of 124 components has 116 left after duplicates are removed.

## What Banana Chain adds over Syft

Syft only lists components. Banana Chain runs Grype on that list and shows what the components are exposed to:

- **Vulnerability counts and severity.** Each finding has a severity, CVSS score and reported fix. For Flask (default branch, 2026-12-01) the app found 54 findings (3 Critical, 19 High, 26 Medium, 6 Low) across 11 of 116 components.
- **A summary and a table.** A severity breakdown, assessment coverage, and a component table with search and filters, plus upgrade suggestions.
- **No CLI needed.** Paste a GitHub URL or upload files in the browser. There is nothing to install or run, and the CycloneDX SBOM can still be downloaded.

## Reproduce

```bash
# Syft 1.54.1 (same as the app)
curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sudo sh -s -- -b /usr/local/bin v1.54.1
syft --version
python scripts/compare_sboms.py --real
```

The script clones the pinned Flask and Gin tags, checks their commits, and prints the table above.