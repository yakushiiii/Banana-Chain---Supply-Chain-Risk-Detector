# Banana Chain: Supply Chain Risk Detector

## What it does

Banana Chain is a supply chain risk detector. You give it a public GitHub repo or upload your project files, and it generates a CycloneDX SBOM, checks dependencies for known vulnerabilities, scores risk, and lets you inspect results and scan history in the web dashboard.

## Pipeline overview

![Pipeline diagram showing upload, Syft scan, and results table](docs/images/banana-chain-architecture.png)

1. **Dashboard/Results:** users submit a repo or upload files and inspect findings.
2. **Backend API:** FastAPI receives scan requests and serves results and history.
3. **Job Queue:** Redis and Celery run scans in the background.
4. **Scan Repo:** Syft lists dependencies (CycloneDX SBOM) and C/C++ analyzers inspect build files.
5. **Find Risks:** each dependency is matched against Grype vulnerability data and scored.
6. **Database:** PostgreSQL stores scans, dependency lists, and findings.

## Tech stack

- **Frontend:** React 19, TypeScript, Vite, Tailwind CSS (Node 24)
- **Backend:** Python 3.12, FastAPI, Celery, Redis
- **Scanning:** Syft (`v1.54.1`), Grype (`v0.122.1`)
- **Database:** PostgreSQL 16, SQLAlchemy, Alembic
- **Containers:** Docker Compose

# Quickstart

## Option 1: Docker Compose (Recommended)

This starts PostgreSQL, Redis, database migrations, the FastAPI backend, Celery worker/beat, and the Vite frontend together.

1. Copy the example environment file and adjust credentials if needed:
   ```bash
   cp .env.example .env
   ```
2. Build and start all services:
   ```bash
   docker compose up --build
   ```
3. Open the dashboard at `http://localhost:5173` (FastAPI OpenAPI docs are at `http://localhost:5000/docs`).

## Option 2: Run Locally (Without Full Compose)

Running the API and worker directly on your host requires **Python 3.12**, **Node 24+**, **PostgreSQL**, **Redis**, **Syft**, and **Grype** on your `PATH`.

### 1. Install Syft & Grype

The backend runs [Syft](https://github.com/anchore/syft) (`v1.54.1`) to build an SBOM and [Grype](https://github.com/anchore/grype) (`v0.122.1`) to match vulnerabilities.

**Windows**
1. Download the Windows `.zip` for each tool from its GitHub releases page (`anchore/syft` and `anchore/grype`).
2. Unzip, and put `syft.exe` and `grype.exe` in a folder on your `PATH` (for example `C:\tools`).
3. Open a **new** terminal so the `PATH` change shows up.

**WSL / Linux / Mac**
```bash
curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sudo sh -s -- -b /usr/local/bin
curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sudo sh -s -- -b /usr/local/bin
```
On a Mac with Homebrew, `brew install syft grype` also works.

Verify the install and download the vulnerability database once up front (otherwise the first scan waits on the download):
```bash
syft --version
grype --version
grype db update
```

### 2. Configure Environment & Start Services

1. Copy `.env.example` to `.env` and keep `POSTGRES_*`, `DATABASE_URL` (`localhost:5432`), and `REDIS_URL` (`localhost:6379/0`) in sync:
   ```bash
   cp .env.example .env
   ```
2. Ensure PostgreSQL and Redis are running (for example `docker compose up -d postgres redis`).
3. In terminal 1, install Python dependencies, run migrations, and start the API from the repo root:
   ```bash
   pip install -r requirements.txt
   python -m alembic upgrade head
   uvicorn app.main:app --port 5000
   ```
4. In terminal 2, start the Celery worker from the repo root:
   ```bash
   celery -A app.workers.celery_app.celery_app worker --loglevel=info
   ```
5. In terminal 3, install frontend dependencies and start Vite:
   ```bash
   cd frontend
   npm ci
   npm run dev
   ```
6. Open `http://localhost:5173`. Vite proxies `/api`, `/health`, and `/scans` to `http://127.0.0.1:5000`, so use port `5173` in the browser.

## Running Checks & Tests

**Frontend** (from `frontend/`, Node 24+):
```bash
npm run lint
npm run build
npm test
```

**Backend** (from repo root):
```bash
python -m ruff check .
python -m pytest -q
```

## Tool comparison

How Banana Chain compares with Syft and GitHub's Dependency graph and Dependabot:

- [docs/comparison.md](docs/comparison.md): test repos, criteria, summary table and conclusions
- [docs/syft-comparison.md](docs/syft-comparison.md): Banana Chain vs Syft component counts
- [docs/github-comparison.md](docs/github-comparison.md): Banana Chain vs GitHub Dependency graph and Dependabot

## Project structure

```
app/               FastAPI app, API routes, schemas, analyzers, and Celery worker
frontend/          React + TypeScript + Vite dashboard and unit tests
migrations/        Alembic database migrations
docker/            Dockerfiles for the app and sandboxed build runner
scripts/           SBOM comparison and C/C++ CPE table scripts
docs/              ADRs, API examples, task specs, and images
tests/             Backend pytest suite and fixture repositories
docker-compose.yml Multi-service development stack
models.py          SQLAlchemy ORM models
settings.py        Pydantic settings loaded from .env
requirements.txt   Python dependencies
```

## Contributing

See [CONTRIBUTING.md](.github/CONTRIBUTING.md).

## License

See [LICENSE](/LICENSE)
