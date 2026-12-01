# Tool comparison: test repos and criteria

This file lists what we scan and how we judge the results when comparing Banana Chain with other dependency scanners. Anyone on the team should be able to repeat every run from this page.

## Tools compared

| Tool | How we run it |
|---|---|
| Banana Chain | Syft (SBOM) then Grype (vulnerabilities), the same two commands the app runs in `app/run_syft.py` and `app/run_grype.py` |
| Trivy | `trivy fs` |
| OSV-Scanner | `osv-scanner scan source` |

Record the exact version of every tool next to the results. Different Syft versions find different components (see the note under the fixtures).

## Test repos

### Fixture apps (in `tests/fixtures/repos/`)

| Repo | Language | What it is for | Expected components (Syft 1.55.0) |
|---|---|---|---|
| `js-app` | JavaScript (npm lockfile) | Many transitive deps, one known vulnerable package (`lodash@4.17.20`) | 54 |
| `py-app` | Python (`requirements.txt`) | Few deps, three known vulnerable (`requests`, `urllib3`, `PyYAML`) | 6 |
| `go-app` | Go (`go.mod`/`go.sum`) | Small, one known vulnerable (`golang.org/x/text@v0.3.7`) | 5 |
| `empty-repo` | none | Must report 0 components, 0 vulnerabilities, no crash | 0 |

Expected results are in `tests/fixtures/README.md`.

Note: with Syft 1.57.2 `go-app` gives 4 components, not 5, because the main module `go-app` is no longer listed. Always use the same Syft version for every tool run and write it down.

### Real public repos (pinned, so results don't drift)

| Repo | Language | Pinned to | Commit | Why |
|---|---|---|---|---|
| `pallets/flask` | Python (`uv.lock`) | tag `3.1.3` | `22d924701a6ae2e4cd01e9a15bbaf3946094af65` | The sample repo in the UI, mid-size Python project |
| `gin-gonic/gin` | Go (`go.mod`/`go.sum`) | tag `v1.12.0` | `73726dc606796a025971fe451f0aa6f1b9b847f6` | Different ecosystem from Flask, has a lockfile, similar size |

A quick Syft 1.57.2 check on these tags gave about 145 components for Flask and 54 for Gin, so both scan fine. These numbers are only a sanity check, not the expected answer.

## Criteria

| Criterion | What we measure | How |
|---|---|---|
| Components found | Number of packages in the SBOM, split into libraries and files if the tool reports types | Count `components` in CycloneDX output (treat a missing key as 0) |
| Vulnerabilities found | Number of distinct findings (package + vulnerability ID), plus how many known-vulnerable fixture packages were caught | Count matches in each tool's JSON; check against the fixture table |
| Severity data | Counts per Critical/High/Medium/Low/Negligible/Unknown, and whether CVSS scores and fixed versions are given | From each tool's JSON |
| Speed | Wall-clock time of a full scan, median of 3 runs, vulnerability DB already downloaded | `time` on the command |
| Setup effort | Install steps, time from nothing to first scan, extra dependencies (Docker, Postgres, Redis, etc.) | Written by whoever does the run, in minutes and steps |

Rules so runs are fair:
- Update each tool's vulnerability DB once before timing, and note the date.
- Run all tools on the same folder on the same machine.
- Do not commit `node_modules/` (the fixtures README explains why).

## How to reproduce

### 1. Install

```bash
# Syft and Grype (see README.md for Windows)
curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sudo sh -s -- -b /usr/local/bin
curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sudo sh -s -- -b /usr/local/bin
grype db update
syft --version && grype --version

# Trivy and OSV-Scanner: follow their install pages, then record versions
trivy --version && osv-scanner --version
```

### 2. Get the real repos at the pinned commits

```bash
mkdir -p /tmp/cmp && cd /tmp/cmp
git clone --depth 1 --branch 3.1.3 https://github.com/pallets/flask.git
git clone --depth 1 --branch v1.12.0 https://github.com/gin-gonic/gin.git
git -C flask rev-parse HEAD   # should print 22d924701a6ae2e4cd01e9a15bbaf3946094af65
git -C gin rev-parse HEAD     # should print 73726dc606796a025971fe451f0aa6f1b9b847f6
```

### 3. Run Banana Chain's pipeline

The script runs Syft then Grype on the four fixtures and prints one results row per repo. Add `--real` to also clone and scan the two pinned repos (it checks the commit SHAs).

```bash
python scripts/run_comparison.py --real
```

To run a single folder by hand instead:

Run from the project root. Change `TARGET` for each repo (`tests/fixtures/repos/py-app`, `/tmp/cmp/flask`, etc.).

```bash
TARGET=tests/fixtures/repos/py-app
time (syft dir:$TARGET -o cyclonedx-json -q > sbom.json && grype sbom:sbom.json -o json > grype.json)
python3 -c "import json;print('components:', len(json.load(open('sbom.json')).get('components', [])))"
python3 -c "import json;print('findings:', len(json.load(open('grype.json'))['matches']))"
```

This is the same Syft and Grype calls the backend makes, so the numbers match the app, and it works on pinned commits. The app itself only clones the default branch (`git clone --depth 1`), so a URL scan of Flask can change over time.

### 4. Spot-check through the app (end to end)

Scans now run in the background (Postgres, Redis and a Celery worker), so start everything with Docker Compose from the project root (needs a `.env`, copy `.env.example`):

```bash
docker compose up -d --build        # api on localhost:5000, worker, postgres, redis
curl -s -F "files=@tests/fixtures/repos/py-app/requirements.txt" localhost:5000/api/scan
curl -s -F "url=https://github.com/pallets/flask" localhost:5000/api/scan
curl -s localhost:5000/api/scan/<scan_id>       # repeat until status is completed
```

The first two calls return a `scan_id` with status `queued`. Use that id in the third call. The URL run clones the default branch, so its numbers can change over time. The app's time includes queueing and cloning, so don't mix it with the folder timings from step 3. The GitHub API limits unauthenticated requests, so wait a bit if you get "Rate limited".

### 5. Run the other tools on the same folder

```bash
time trivy fs --scanners vuln --format json -o trivy.json $TARGET
trivy fs --format cyclonedx -o trivy-sbom.json $TARGET        # for the component count
time osv-scanner scan source -r --format json --output osv.json $TARGET
```

If a flag has changed in a newer version, use `--help` and write the command that worked here.

## Recording results

One row per tool per repo. Put the table in `docs/comparison-results.md` (or below this line), with tool versions, DB date, machine and who ran it.

| Repo | Tool | Components | Vulns | Crit / High / Med / Low / Neg / Unk | Time (s, median of 3) | Setup notes |
|---|---|---|---|---|---|---|