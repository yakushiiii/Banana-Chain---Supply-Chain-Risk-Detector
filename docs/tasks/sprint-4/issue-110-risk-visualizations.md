---
id: issue-110
story: US-106
sprint: 4
assignee: Justin Thai
estimate_hours: 3
---

# Risk visualizations

## Description
Serves issue #106 (Create web dashboard and visualizations) and implements issue #110. Adds a severity chart, an ecosystem breakdown chart, and a Top 5 riskiest packages list to the scan summary using plain SVG and CSS.

External charting libraries and changes to `App.tsx` or backend routes are out of scope.

## Specs
- In `frontend/src/visualizationPresentation.ts`:
  - Compute severity slices using the existing table badge colors, keeping `Unknown` and `Not checked` separate from `None`.
  - Group components by PURL type (`pypi`, `npm`, `golang`, etc.), falling back to `No PURL` when missing.
  - Rank up to 5 assessed packages by highest risk score and vulnerability count, excluding clean or unchecked items.
- In `frontend/src/RiskVisualizations.tsx`:
  - Render the severity SVG donut chart, ecosystem bar chart, and Top 5 riskiest packages list.
  - Show clear empty/unavailable messages for zero-component and partial scans.
- In `frontend/src/SecuritySummary.tsx`:
  - Display the visualizations below the assessment coverage summary.
- In `frontend/tests/visualizationPresentation.test.mjs`:
  - Add unit tests for severity, ecosystem, ranking, empty scans, and partial/`Unknown` states.

## Requirements
- No new runtime dependencies.
- Keep `App.tsx` and `api/scan.ts` untouched.
- Existing lint, build, and frontend tests pass.

## Acceptance criteria
1. Severity chart uses the same colors as the table badges.
2. Ecosystem chart renders component counts from PURL types.
3. Top 5 riskiest packages list displays the highest-risk assessed packages.
4. Empty scans, partial scans, and `Not checked` / `Unknown` components do not break or mislead the charts.
5. Frontend lint, build, and tests pass.
