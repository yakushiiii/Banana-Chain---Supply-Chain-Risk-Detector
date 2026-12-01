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

## Vulnerability findings navigation

- The findings section is collapsible and defaults to ten package/advisory groups per page (10, 25 or 50). The default sort is highest known CVSS first, with unknown scores last.
- Search matches package names, versions, PURLs, advisory IDs, aliases and fixed versions; severity and reported-fix filters combine with search. Counts on the severity buttons represent distinct display findings before filtering, while pagination counts groups.
- Equivalent Grype matches are combined for display only; raw match counts remain visible. Conflicting remediation information is retained. Groups use the advisory ID and version-independent PURL, preserving qualifiers and subpaths. Without a PURL, grouping is conservative and uses the known name/version rather than assuming an ecosystem. Unknown advisory IDs remain separate.
- Each affected version retains its own remediation details. No cross-version upgrade is inferred. The affected package identity count is a display metric, not a guarantee of unique packages across ecosystems without identifiers.
- New scans reset filters and expanded rows. Partial scans retain the incomplete-assessment warning; raw results, persisted scores and CycloneDX downloads are unchanged.
- Browser verification: scan a repository with many advisories, check duplicate matches and multiple affected versions, search by CVE, filter by severity and fix availability, navigate pages, and expand/collapse groups and the entire section.
