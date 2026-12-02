# Release Documents

Everything for the Banana Chain 1.0 release.

| Document | What it is |
|---|---|
| [Release Summary](../Release%20Summary%20Document/Release%20Summary.pdf) | Key user stories, known bugs and product backlog |
| [User Guide](User%20Guide.md) | How to use the Banana Chain dashboard |
| [Test Plan and Report](../Test%20Plan%20and%20Report/Test_Plan_and_Report.pdf) | System test scenarios, results, and unit tests |
| [bom.cdx.json](bom.cdx.json) | CycloneDX SBOM listing Banana Chain's own dependencies |

## Installation

See the [README](../../README.md) for requirements and setup (Docker Compose or running locally).

## Dependencies

- System: Docker and Docker Compose, Syft v1.54.1, Grype v0.122.1. Running without Compose also needs Python 3.12, Node 24, PostgreSQL 16 and Redis 7.
- Python packages: [requirements.txt](../../requirements.txt)
- Frontend packages: [frontend/package.json](../../frontend/package.json)
- Full list with versions: [bom.cdx.json](bom.cdx.json)

## Design documents

- [Pipeline overview](../../docs/images/pipeline-overview.png)
- Architecture decisions: [shared schemas](../../docs/adr/0001-shared-schemas.md), [database schema and delete behavior](../../docs/adr/0001-database-schema-and-delete-behavior.md), [vulnerability contract](../../docs/adr/0002-vulnerability-contract.md)
- [Risk scoring](../../docs/scoring.md) and [remediation](../../docs/remediation.md)
- [Scan results UI](../../docs/final-scan-ui.md)
- [Tool comparison](../../docs/comparison.md), [vs Syft](../../docs/syft-comparison.md), [vs GitHub](../../docs/github-comparison.md)

## Scrum documents

The release plan, sprint plans and reports, team working agreement and definition of done are in [Scrum Documents](../Scrum%20Documents/).