# CloudKavach — AWS Security & FinOps Auditing Platform

CloudKavach is a full-stack AWS security posture and FinOps waste-detection platform built around **Prowler (`JSON-OCSF`)**, **FastAPI**, **PostgreSQL**, **React/TypeScript**, **Terraform**, and **Docker**. It combines read-only AWS auditing, custom Prowler controls, cost-waste heuristics, IaC drift checks, and opt-in Slack webhook alerting.

---

## Architecture Flow

```text
React/TS UI ──► FastAPI (/api) ──► PostgreSQL (queued scan)
                                        │
                                        ▼
                             Separate Scan Worker
                        (Prowler CLI + FinOps Scanner)
                                        │
                    ┌───────────────────┴───────────────────┐
                    ▼                                       ▼
          Prowler JSON-OCSF                        FinOps Engine (boto3 / mock)
      + 3 Custom Checks (HTTPS/Lambda)         (EBS, Snapshots, Idle EC2, Tags)
                    │                                       │
                    └───────────────────┬───────────────────┘
                                        ▼
                       PostgreSQL ──► Dashboard / Compare / CSV & PDF / Slack Alerts
```

See [docs/architecture.md](docs/architecture.md) for scan idempotency, partial-permission handling, retry budgets, and verification gates.

---

## Repository Layout

| Path | Purpose |
|---|---|
| `backend/app/main.py` | FastAPI entry point, CORS/security headers, `/api/health`, `/api/*` routers |
| `backend/app/worker/scan_worker.py` | Standalone async scan worker (claims jobs, runs Prowler & FinOps, triggers alerts) |
| `backend/app/finops/` | Read-only AWS FinOps waste scanner (`mock` fixture mode and `aws` `boto3` mode) |
| `backend/app/services/alerts.py` | Opt-in Slack-compatible alert builder & webhook dispatcher with secret redaction |
| `backend/app/services/report_generator.py` | Formula-safe CSV & ReportLab PDF exporter (security + FinOps heuristic summary) |
| `custom_checks/` | 3 custom Prowler checks (`sqs`, `sns`, `awslambda`) |
| `infra/terraform/` | Least-privilege read-only IAM role/policy IaC for security + FinOps auditing |
| `scripts/check_drift.sh`, `scripts/check_drift.py` | Non-interactive Terraform `fmt`, `validate`, and `-detailed-exitcode` drift checks |
| `frontend/` | React 19 + TypeScript + Astryx + Recharts console (`Ctrl K` palette, bulk triage) |
| `.github/workflows/ci.yml` | CI pipeline: Ruff lint, Alembic DDL check, `pytest`, TypeScript/Vite build, Terraform validate, Docker builds |

---

## Required Read-Only IAM Permissions

Provisioned declaratively in [infra/terraform/](infra/terraform/README.md) (zero write, modify, delete, or auto-remediation permissions):

- **Validation & Security:** `sts:GetCallerIdentity`, `sts:AssumeRole` (with optional `sts:ExternalId`), AWS managed `SecurityAudit`
- **Custom Checks:** `sqs:ListQueues`, `sqs:GetQueueAttributes`, `sns:ListTopics`, `sns:GetTopicAttributes`, `lambda:ListFunctions`, `lambda:GetFunctionConcurrency`
- **FinOps Waste & Idle Metrics:** `ec2:DescribeRegions`, `ec2:DescribeVolumes`, `ec2:DescribeSnapshots`, `ec2:DescribeInstances`, `ec2:DescribeTags`, `cloudwatch:GetMetricStatistics`, `cloudwatch:ListMetrics`

---

## Features & Engineering Guarantees

### 1. Security & Access Controls
- **No Shell Strings:** Prowler runs via `subprocess.run(..., shell=False)` with an explicit argument list, sanitized environment (`build_safe_subprocess_env`), timeouts, and `50 MiB` output size caps.
- **Single Active Scan Lock:** Enforced at both API (`409 Conflict`) and PostgreSQL partial unique index (`uq_scans_active_account`).
- **Protected Exports:** `/api/reports/{id}` enforces JWT ownership, path containment, and CSV formula injection neutralization (`=`, `+`, `-`, `@`, `\t`, `\r`).

### 2. CloudKavach Weighted Security Score
- **Weights:** `Critical = 10`, `High = 6`, `Medium = 3`, `Low = 1`
- **Formula:** `Score = passed_weight / (passed_weight + failed_weight) * 100`
- Excludes `Informational`, `MANUAL`, and `MUTED` results; returns `null` (`N/A`) when nothing was evaluated. FinOps findings never distort the security score.

### 3. FinOps & Waste Detection (`backend/app/finops/`)
Detects:
1. Unattached EBS volumes (`available` state with zero attachments)
2. Stale EBS snapshots exceeding configurable age (`FINOPS_SNAPSHOT_STALE_DAYS=90`)
3. Idle / low-CPU EC2 instances (`FINOPS_EC2_IDLE_CPU_THRESHOLD=5.0` over `14` days)
4. `gp2` → `gp3` volume migration candidates
5. Missing required cost-allocation tags (`Owner`, `Env`, `Service`)

All savings values are **explicitly marked as heuristic estimates** (never guaranteed AWS billing truth).

#### Sample Offline FinOps JSON Output (`GET /api/finops/sample`)
```json
{
  "mode": "mock",
  "account_id": "111122223333",
  "regions_scanned": ["us-east-1"],
  "summary": {
    "total_findings": 8,
    "by_category": {
      "unattached_ebs": 1,
      "gp2_to_gp3": 2,
      "missing_tags": 3,
      "stale_snapshot": 1,
      "idle_ec2": 1
    },
    "estimated_monthly_savings_usd": 84.04,
    "estimated_annual_savings_usd": 1008.48,
    "is_heuristic_estimate": true,
    "estimate_disclaimer": "Heuristic monthly savings estimate using standard on-demand reference rates; not guaranteed AWS billing truth."
  }
}
```

---

## Local & Offline Run Commands

### 1. Full Stack via Docker Compose
```bash
cp .env.example .env
# Update SECRET_KEY (32+ chars) in .env
docker compose up --build
```
- Frontend console: `http://localhost:8080`
- Backend API & Swagger docs: `http://localhost:8000/api/docs`

### 2. Local Development & Offline FinOps Demo (No AWS Credentials Required)
```bash
docker compose up -d db
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate | Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
alembic upgrade head

# Run an offline FinOps mock audit directly in Python:
python -c "import json; from app.finops import run_finops_scan; print(json.dumps(run_finops_scan(mode='mock').model_dump(mode='json'), indent=2))"

# Start API & separate worker:
uvicorn app.main:app --reload --port 8000
python -m app.worker.scan_worker
```

```bash
cd frontend
npm install
npm run dev
```

### 3. Terraform Validation & Drift Check
```bash
# Validate syntax and formatting offline:
python scripts/check_drift.py --validate-only

# Full drift check against live AWS state (requires read-only AWS creds & tfvars):
./scripts/check_drift.sh
```

---

## Running Tests & Quality Checks

```bash
# Backend lint, Alembic DDL check, and full pytest suite (offline mocks/fixtures):
cd backend
ruff check app tests ../scripts/check_drift.py
alembic upgrade head --sql > /dev/null
pytest -v

# Frontend typecheck & production bundle:
cd frontend
npx tsc --noEmit
npm run build
```
