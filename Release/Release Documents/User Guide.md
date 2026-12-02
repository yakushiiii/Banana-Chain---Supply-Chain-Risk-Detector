# Banana Chain User Guide

Banana Chain scans a project's dependencies and shows which ones have known vulnerabilities, how risky they are, and what version to upgrade to. You can scan a public GitHub repo or upload your project files, and you get back a CycloneDX SBOM you can add to your project.

This guide covers how to use the web dashboard. For installing and running Banana Chain, see the [README](../../README.md).

## Before you start

Start Banana Chain with Docker Compose (see the README Quickstart), then open the dashboard at `http://localhost:5173`.

Under **System Status**, API and Database should both show **Healthy**. If either one isn't healthy, the backend isn't running yet, so wait a minute or check `docker compose logs`.

## Scan a GitHub repository

1. Select the **GitHub Link** tab.
2. Paste a public GitHub URL, like `https://github.com/pallets/flask`. You can also click **Paste Sample** to fill in Flask.
3. Click **Analyze GitHub Repository**.

Only public repos on github.com are supported. If the URL is from another site or isn't a valid repo, you'll see an error and no scan starts.

## Scan your own files

1. Select the **Upload Repo / Files** tab.
2. Click **Choose files to upload** and pick your project files. Dependency files like `requirements.txt`, `package-lock.json` or `go.mod` give the best results.
3. Click **Upload & Analyze Repo**.

## While the scan runs

Scans run in the background, so the page stays usable. The **Scan status** box shows what step the scan is on, for example "Cloning repository…", "Generating SBOM…" or "Matching vulnerabilities with Grype…". Bigger repos can take a few minutes.

When it's done you'll see **Scan completed successfully.** If the SBOM was made but the vulnerability check couldn't finish, the status says "SBOM available; vulnerability assessment incomplete." You still get the full dependency list in that case.

## Reading your results

### Security Posture

The top of **Scan Results** gives you the overall picture:

- **Overall risk**, like "Critical risk detected", based on the worst vulnerability found
- **Total components**: how many dependencies Banana Chain found
- **Highest assessed risk**: the highest risk score in the project, out of 10
- **Component severity breakdown**: how many dependencies are Critical, High, Medium, Low, Negligible or Unknown. Click a severity to show only those dependencies in the table below, and click it again to clear it.
- **Assessment coverage**: how many dependencies were Flagged, had No known vulnerabilities, or were Not assessed

A scan isn't a guarantee that a project is secure. It only finds vulnerabilities that are already known and published.

### Charts

Next to the results you'll see a **Severity distribution** chart, **Components by ecosystem** (for example pypi, npm or golang), and the **Top 5 riskiest packages**.

### Components table

The table lists every dependency with its version, number of vulnerabilities, severity and risk score. Use the tabs above it to choose what you see:

- **Assessed**: dependencies that were checked for vulnerabilities (shown by default)
- **Vulnerable**: only the dependencies with known vulnerabilities, which is the place to start
- **Not assessed**: dependencies that couldn't be checked
- **All**: everything

You can also search by name, version or package ID, and filter by severity.

### Vulnerability details and how to fix them

Click **View details** on a dependency to see each of its vulnerabilities:

- the advisory ID (for example a GHSA or CVE ID), severity and CVSS score
- a short description of the problem
- the fix status and the versions that fix it
- an **Upgrade candidate**, which is the version we recommend upgrading to
- links to the advisory pages

Click **Hide details** to close it. The **Vulnerability findings** section lists every advisory found in the scan, so you can also browse them by severity and see which ones have reported fixes.

## Download the SBOM

Click **Download CycloneDX JSON** to save the SBOM as `bom.cdx.json`. It's a standard CycloneDX file listing every dependency with its version, package ID (purl) and license, so you can add it to your project or use it with other tools.

## Scan history

Click **History** in the top navigation to see your past scans. **View Scan** opens a saved scan's results, and **Delete** removes it.

## Scanning C/C++ projects

C and C++ projects usually don't have a dependency file like `requirements.txt`, so Banana Chain also looks at their build files (Makefiles and `CMakeLists.txt`) to find the libraries they use.

For more exact results on a GitHub repo, check **Capture C/C++ build dependencies** before you click Analyze. Banana Chain then builds the project in an isolated Docker sandbox with no network access and records the exact libraries and versions it actually links, which are then checked for vulnerabilities. This is slower than a normal scan. You can change the sandbox's **Timeout (s)**, **CPUs** and **Memory (MB)** limits, or leave the defaults.

## Clearing results

Click **Clear Results** to clear the current scan from the page so you can start a new one.