# CloudKavach — AWS Security Auditing Platform

CloudKavach is a full-stack AWS security auditing and posture management platform built on **Prowler** (`JSON-OCSF`). It provides user isolation, read-only AWS account validation, asynchronous Prowler scan execution in a dedicated worker, a custom weighted security score model, cross-scan finding lifecycle tracking, safe scan comparison, 3 custom Prowler checks, and formula-safe CSV/PDF audit reporting.

---

## Architecture Flow

```text
React/TS UI ──► FastAPI (/api) ──► PostgreSQL (queued scan)
                                        │
                                        ▼
                             Separate Scan Worker
                                        │
                         (subprocess, shell=False, fixed binary)
                                        ▼
                         Prowler CLI + 3 Custom Checks
                                        │
                                        ▼
                             JSON-OCSF (.ocsf.json)
                                        │
                                        ▼
                      Pydantic Parser + Custom Score Engine
                                        │
                                        ▼
                       PostgreSQL ──► Dashboard / Reports
```

---

## Tech Stack

- **Frontend:** React 19, TypeScript, Vite, Tailwind CSS v4, Recharts, Framer Motion, Lucide Icons (5 switchable themes)
- **Backend:** Python 3.12, FastAPI, Pydantic v2, ReportLab (PDF), PyJWT, bcrypt
- **Database:** PostgreSQL 16, SQLAlchemy 2.1, Alembic migrations
- **Scanner & AWS SDK:** Prowler CLI (`5.55.0`, isolated venv), `boto3` (read-only STS)
- **Testing & Ops:** `pytest`, Docker Compose, GitHub Actions CI

---

## Key Features

### 1. Security & Access Controls
- **Read-Only AWS Target Setup:** Supports AWS CLI profiles or IAM Role ARN + External ID (`sts:AssumeRole` + `sts:GetCallerIdentity`). Zero AWS access keys are stored, logged, or returned.
- **No Shell Strings:** Prowler runs via `subprocess.run(..., shell=False)` with a fixed binary path, allowlisted environment (`build_safe_subprocess_env`), regex-validated inputs, timeout enforcement, and max output size limits.
- **Single Active Scan Lock:** Enforced at both API (`409 Conflict`) and DB levels (`uq_scans_active_account` partial unique index).
- **Per-User Isolation:** JWT Bearer authentication (`HS256` with `iss` and `jti` claims) scopes every account, scan, finding, comparison, and report to its owner.
- **Protected Reports & CSV Formula Injection Protection:** `/api/reports/{id}` enforces ownership + path containment and neutralizes leading `=`, `+`, `-`, `@`, `\t`, `\r` cells with a `'`.

### 2. CloudKavach Weighted Security Score
- **Weights:** `Critical = 10`, `High = 6`, `Medium = 3`, `Low = 1`
- **Formula:** `Score = passed_weight / (passed_weight + failed_weight) * 100`
- Excludes `Informational`, `MANUAL`, and `MUTED`/`Suppressed` findings. Shows `N/A` when nothing was evaluated.

### 3. Finding Lifecycle & Scan Comparison
- **Workflow States:** `open`, `in_progress`, `resolved`, `accepted_risk` (`PATCH /api/findings/{id}`), persisted across scans by deterministic SHA-256 fingerprint. Any `resolved` finding that fails again is **automatically reopened** to `open`.
- **Scan Comparison (`GET /api/scans/{id}/compare`):** Categorizes findings into `new`, `fixed`, and `still_open` with `score_delta`. **Failed or partial-scope scans never mark findings as fixed.**

### 4. Custom Prowler Checks (`custom_checks/`)
1. `sqs_queues_https_in_transit_policy` (`sqs`, High) — verifies SQS queue policies enforce `aws:SecureTransport` for core data-plane actions.
2. `sns_topics_https_in_transit_policy` (`sns`, High) — verifies SNS topic access policies enforce `aws:SecureTransport` for publishing/subscribing.
3. `awslambda_function_reserved_concurrency_configured` (`awslambda`, Medium) — inspects `ReservedConcurrentExecutions` via read-only `lambda:GetFunctionConcurrency` to prevent account-wide concurrency exhaustion.

---

## Database & API Reference

- **Tables:** `users`, `aws_accounts`, `scans`, `findings`, `reports`
- **Endpoints (`/api`):**
  - `POST /api/auth/register`, `POST /api/auth/login`, `GET /api/auth/me`
  - `GET/POST /api/accounts`, `GET/DELETE /api/accounts/{id}`, `POST /api/accounts/validate`
  - `GET/POST /api/scans`, `GET /api/scans/{id}`, `GET /api/scans/{id}/compare`
  - `GET /api/findings`, `GET/PATCH /api/findings/{id}`
  - `GET /api/dashboard/summary`
  - `GET /api/checks/custom`
  - `GET/POST /api/reports`, `GET /api/reports/{id}`

---

## Local Setup & Running

### 1. Environment Configuration
```bash
cp .env.example .env
# Update SECRET_KEY (minimum 32 characters) and DATABASE_URL in .env
```

### 2. Start PostgreSQL (Docker Compose)
```bash
docker compose up -d db
```

### 3. Backend API & Scan Worker
```bash
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate   |   Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
alembic upgrade head

# Terminal 1: FastAPI server
uvicorn app.main:app --reload --port 8000

# Terminal 2: Separate scan worker
python -m app.worker.scan_worker
```

### 4. Prowler Virtual Environment (Isolated)
```bash
python -m venv prowler-venv
# Install Prowler inside prowler-venv (Python 3.10–3.13)
prowler-venv/Scripts/pip install prowler
```

### 5. Frontend UI
```bash
cd frontend
npm install
npm run dev
```

---

## Running Tests
All automated backend tests use sanitised sample OCSF fixtures and mocked `boto3`/Prowler subprocesses (no AWS credentials required):
```bash
cd backend
pytest -v
```
Frontend type-checking and production build:
```bash
cd frontend
npm run build
```
