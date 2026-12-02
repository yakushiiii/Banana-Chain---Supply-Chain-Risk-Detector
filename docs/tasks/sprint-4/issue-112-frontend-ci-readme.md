---
id: issue-112
story: US-106
sprint: 4
assignee: Justin Thai
estimate_hours: 2
---

# Front-end CI and README quickstart

## Description
Serves issue #106 (Create web dashboard and visualizations) and implements issue #112. Adds a `frontend` job to the CI workflow so front-end lint and build errors fail pull requests, and fills in the README quickstart with clear steps and a screenshot so a teammate can run the dashboard locally.

Refactoring `App.tsx` (#108) and adding new dashboard visualizations (#110) are out of scope.

## Specs
- In `.github/workflows/ci.yml`:
  - Add a `frontend` job running on `ubuntu-latest` with Node 24 (`actions/setup-node@v4`) and `working-directory: frontend`.
  - Run `npm ci`, `npm run lint`, `npm run build`, and the frontend tests (`npm test`).
- In `frontend/package.json`:
  - Add a `test` script that runs the test files in `frontend/tests/`.
- In `docs/images/`:
  - Save an up-to-date screenshot of the dashboard (`dashboard.png`).
- In `README.md`:
  - Add a Quickstart section covering both `docker compose up --build` and running the backend, Celery worker, Postgres/Redis, and Vite dev server locally.
  - Explain `.env` setup (`.env.example`), Alembic migrations, and the `http://localhost:5173` URL.
  - Embed the dashboard screenshot and update the `Tech stack` and `Project structure` sections to match the current repo.

## Requirements
- No new runtime dependencies.
- Keep backend CI (`ruff check .`, `pytest -q`) and Docker Compose builds passing.
- Do not change app logic unless fixing an existing lint or TypeScript error caught by the new CI job.

## Acceptance criteria
1. `.github/workflows/ci.yml` includes a `frontend` job running `npm ci`, `npm run lint`, `npm run build`, and `npm test`.
2. Front-end lint or build errors cause the `frontend` CI job to fail.
3. `README.md` has step-by-step instructions to start the dashboard from a fresh `.env` copy.
4. `README.md` includes an up-to-date screenshot of the dashboard.
5. `README.md` `Tech stack` and `Project structure` match the current codebase.
