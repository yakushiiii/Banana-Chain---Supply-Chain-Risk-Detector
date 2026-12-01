# Scan results and status UI (#56, #69, #73)

The React client uses the existing asynchronous `/api/scan` and
`/api/scan/{task_id}` endpoints. It maps the worker's completed response to
`done` or `partial` using `result.status` and `vulns_ok`. It does not change
Celery's API contract or the CycloneDX download.

- Risk scores use the backend's CVSS-based component scores. Missing scores
  display N/A; estimated scores are labeled. The UI does not calculate risk.
- Unassessed and unknown-severity components are not counted as clean.
- The advisory table displays raw Grype matches, which may include duplicate
  or unmapped advisories; persisted associations are counted separately.
- Polling is bounded to ten minutes per attempt, with a 15-second request
  timeout and up to three consecutive unsuccessful status requests. A status
  connection failure is not reported as a confirmed worker failure. Users can
  resume tracking the same task or stop tracking without cancelling it.
- A partial scan retains the SBOM download. A zero-component scan is shown
  explicitly and is not presented as a security guarantee.
- Build failure handling: the existing scan worker detects build systems but
  does not run the sandbox builder. A failed scan returned by the worker is
  displayed, but a dedicated build-failure flow is not implemented by this UI PR.

## Verification

From `frontend`, using Node 24:

```sh
npm ci
npm run lint
npm run build
node --experimental-strip-types --test tests/scanPresentation.test.mjs
```

With the updated backend and migration running, verify in the browser:

1. Submit a public repository; confirm queued/running phases, then completed
   results. Verify advisory details and risk scores against the response.
2. Submit a nonexistent public repository; confirm the scan fails visibly
   and the input can be used again.
3. Upload a plain text file; if the scanner detects zero components, confirm
   the empty state and SBOM download.
4. In a local test environment only, simulate an unavailable Grype scanner;
   confirm partial results, N/A scores, and the retained SBOM.
5. Temporarily interrupt the status service during a scan; verify that the
   client reports unconfirmed status and can resume polling the same task.
