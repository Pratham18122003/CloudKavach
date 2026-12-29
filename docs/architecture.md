# CloudKavach Architecture & Operational Reliability

This document describes how CloudKavach coordinates security scanning, FinOps waste detection, Terraform IaC drift checks, and webhook alerting while remaining safe, idempotent, and verifiable offline.

---

## 1. System Data Flow

1. **Web Console (`frontend/`)**: React + TypeScript + Astryx UI communicates over `/api/*` using Bearer JWT tokens.
2. **API Layer (`backend/app/main.py`)**: FastAPI validates requests with Pydantic v2, enforces per-user ownership on every query, queues scans in PostgreSQL, and serves formula-safe CSV/PDF reports.
3. **Database (`PostgreSQL` + `Alembic`)**: Stores `users`, `aws_accounts`, `scans`, `findings`, and `reports`. On serverless cold starts, `ensure_database_schema()` acquires a PostgreSQL advisory lock (`pg_advisory_lock`) to initialize missing tables idempotently and align `alembic_version`.
4. **Scan Worker (`backend/app/worker/scan_worker.py`)**: Runs out-of-band from HTTP requests, polling PostgreSQL for `queued` scans, running Prowler (`shell=False`) and optional FinOps checks (`app/finops/`), computing the security score, updating finding lifecycle states, and dispatching opt-in Slack alerts (`app/services/alerts.py`).

---

## 2. Scan Idempotency & Concurrency Guarantees

- **Single Active Scan Lock**: Both `POST /api/scans` and the PostgreSQL partial unique index `uq_scans_active_account` (`WHERE status IN ('queued', 'running')`) ensure at most one queued or running scan exists per AWS account at any time.
- **Atomic Job Claiming**: `claim_next_queued_scan()` executes a conditional `UPDATE scans SET status='running' WHERE id=:id AND status='queued'` so multiple worker instances cannot double-claim the same scan.
- **Stale Scan Recovery**: On worker startup, `recover_stale_scans()` marks abandoned `running` scans exceeding `prowler_timeout_seconds + 120` as `failed`, preventing permanent account locks after worker crashes.
- **Deterministic Fingerprints & Reopen Rules**: Every finding is keyed by `SHA-256(account_id | check_id | resource_id | region)`. `workflow_status` (`open`, `in_progress`, `resolved`, `accepted_risk`) persists across scans; a `resolved` finding that fails again automatically reopens to `open`.
- **Safe Scan Comparison**: `compare_scans()` marks scans as partial/failed when `status != 'completed'` or scope narrows relative to baseline (`services`/`checks`/`regions`), blocking false `fixed` transitions.

---

## 3. Partial-Permission Error Handling

- **STS Validation (`aws_validator.py`)**: Catches `ProfileNotFound`, `NoCredentialsError`, `ClientError`, and `BotoCoreError`, returning structured validation feedback without exposing exception stack traces or temporary STS tokens.
- **FinOps Region/Service Isolation (`finops/scanner.py`)**: Each AWS API call (`ec2:DescribeVolumes`, `ec2:DescribeSnapshots`, `ec2:DescribeInstances`, `cloudwatch:GetMetricStatistics`) handles `ClientError` independently, recording non-fatal warnings in `FinOpsScanResult.warnings` so an `AccessDenied` on CloudWatch metrics never discards EBS volume findings.
- **Custom Lambda Check (`custom_checks/awslambda_function_reserved_concurrency_configured/`)**: Isolates `get_function_concurrency` errors per function and runs with bounded worker threads.

---

## 4. Rate Limits, Timeouts & Retries

- **`boto3` Clients**: Configured with `connect_timeout=5`, `read_timeout=10..15`, and `retries={"max_attempts": 3, "mode": "standard"}` (adaptive exponential backoff on AWS throttling).
- **Prowler Subprocess (`prowler_runner.py`)**: Enforces `prowler_timeout_seconds` (`600s` default), treats exit codes `{0, 3}` as valid completion, caps OCSF JSON reads at `50 MiB`, and strips app secrets (`SECRET_KEY`, `DATABASE_URL`) via `build_safe_subprocess_env()`.
- **Alert Webhook Dispatcher (`services/alerts.py`)**: Enforces a `5s` HTTP timeout, validates `http(s)` scheme, redacts webhook paths and credential patterns before logging, and never rolls back or fails a completed scan if webhook delivery errors.
- **Serverless DB Connections (`db/session.py`)**: Uses `NullPool` on Vercel (`VERCEL=1`) with a `5s` `connect_timeout` so serverless bursts do not exhaust PostgreSQL `max_connections`.

---

## 5. Verification of AI-Generated Code & Custom Checks

Every code change and custom check is validated through deterministic automated checks before merging:

1. **Static & Security AST Checks**: `test_security_no_shell_true_and_report_path_traversal_blocked` parses `prowler_runner.py` AST to assert `subprocess.run(..., shell=False)` and tests CSV formula neutralization + path-containment boundaries.
2. **Real Prowler Metadata Validation**: `test_custom_checks.py` loads `custom_checks/` directly against the isolated `prowler-venv` check loader and executes checks against mocked AWS clients.
3. **Offline Fixtures & Mocked SDKs**: Parser (`test_ocsf_parser.py`), FinOps (`test_finops_and_alerts.py`), worker lifecycle (`test_accounts_and_worker.py`), and drift runner (`check_drift.py`) tests execute offline with zero live AWS credentials.
4. **Schema & CI Gates**: GitHub Actions (`.github/workflows/ci.yml`) runs `ruff check`, `alembic upgrade head --sql`, `pytest -v`, `tsc --noEmit`, `vite build`, `terraform fmt -check` + `terraform validate`, and hardened multi-stage Docker builds.
