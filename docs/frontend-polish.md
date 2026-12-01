# Scan results presentation

- The security summary separates severity from assessment coverage; total components may include files.
- The Assessed view hides unassessed components by default. When no components were assessed, the Not assessed view opens instead. All components remain accessible through the tabs, and the original CycloneDX download is unchanged.
- Search covers displayed names, versions and package identifiers. Severity filtering and pagination work together; changing filters resets the page.
- Vulnerable components are discoverable in the Vulnerable tab, including those with unknown severity.
- Managed workspace prefixes are removed from file names for display only; other names and the original SBOM are preserved.
- Expanding a vulnerability opens a full-width row rather than stretching one table column.

## Verification

From `frontend`, run `npm run lint`, `npm run build`, and `node --experimental-strip-types --test tests/*.test.mjs`. In the browser, scan a repository with findings and unassessed files; verify tab counts, search, severity filtering, paging, expansion and the original SBOM download. Also verify a repository without dependencies and a partial scan.

## Dashboard refinements

- The highest assessed score uses CVSS severity colors and an explicit band label; missing scores remain N/A.
- Assessment coverage metrics use three evenly spaced columns.
- Full hexadecimal commit hashes are abbreviated to seven characters in the table. Expand the hash to view and copy its original value; search still matches the full value.
- Severity cards select the corresponding assessed-component filter and reset search, page and open details. Clicking the selected card again clears the filter. Cards are disabled when nothing has been assessed.
