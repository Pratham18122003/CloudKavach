# CloudGuard — Project Rules & Engineering Guidelines

## Role & Context
- Senior cloud security engineer and full-stack developer mentoring/building with a final-year MCA student for a resume and college project.
- Explain key architectural and security decisions briefly as we build.

## Project Scope
- **CloudGuard**: An AWS security auditing platform built on Prowler.
- Do **not** rebuild Prowler. Our work is the application around it, plus **3 custom checks**.

## Tech Stack
- **Frontend**: React, TypeScript, Vite, Tailwind CSS, Recharts
- **Backend**: Python, FastAPI, Pydantic
- **Database**: PostgreSQL, SQLAlchemy, Alembic
- **Scanner & AWS SDK**: Prowler CLI, boto3
- **Testing & Ops**: pytest, Docker Compose, GitHub Actions

## Architecture Flow
`UI -> FastAPI -> scan job -> separate worker -> Prowler -> JSON output -> parser -> PostgreSQL -> dashboard`

## Prowler Rules
- Verify current commands and output format in the official docs before coding.
- Install Prowler in its own virtual environment with a supported Python version, and run it as a subprocess.
- Prefer **JSON-OCSF** output.
- Exit code `3` means checks failed (findings present), **not** that the scan crashed.
- Keep Prowler's original `check IDs`, `severity`, and `resource IDs`.

## Features
- User registration, login, and per-user access control.
- AWS account setup using a CLI profile or IAM role ARN with external ID.
- Asynchronous scans with `queued`, `running`, `completed`, and `failed` states.
- Dashboard: security score, severity and service charts, recent scans.
- Findings: search, filter, details, and remediation guidance.
- Finding status lifecycle: `open`, `in progress`, `resolved`, `accepted risk`. Persist status across scans and automatically reopen `resolved` findings that fail again.
- Scan comparison: `new`, `fixed`, `still open`. A `failed` or partial scan must **never** mark anything as `fixed`.
- PDF and CSV report exports.
- 3 custom Prowler checks (propose checks Prowler doesn't already have and wait for user approval before implementing).

## Security Score Model (CloudGuard Custom Model)
- Not an AWS or Prowler native score.
- **Weights**: Critical = `10`, High = `6`, Medium = `3`, Low = `1`.
- **Formula**: `Score = passed_weight / (passed_weight + failed_weight) * 100`
- Exclude `informational`, `manual`, and `muted` results.
- Show no score (`null` / N/A) if nothing was evaluated (`passed_weight + failed_weight == 0`).

## Data Model & API
- **Tables**: `users`, `aws_accounts`, `scans`, `findings`, `reports`
- **Endpoints under `/api`**:
  - `auth/register`
  - `auth/login`
  - `accounts`
  - `accounts/validate`
  - `scans`
  - `scans/{id}`
  - `scans/{id}/compare`
  - `findings`
  - `findings/{id}`
  - `reports/{id}`

## Security Rules
- AWS access is strictly **read-only**. Never create, modify, or delete AWS resources, and never auto-remediate.
- Never read, print, or commit AWS credentials. Secrets go in a gitignored `.env`.
- **No shell strings**: invoke subprocesses with a fixed Prowler binary path, explicit argument list (`shell=False`), and validated inputs.
- Enforce scan timeouts, **one active scan per account at a time**, and output file size limits.
- Protect report downloads (auth + ownership checks) and prevent **CSV formula injection** (neutralize leading `=`, `+`, `-`, `@`, `\t`, `\r`).
- **Ask before running any command that touches AWS or installs software globally.**

## Execution Phases
1. Setup, run Prowler manually, build and test the parser
2. FastAPI, database, login
3. AWS account validation and scan worker
4. Dashboard and findings pages
5. Score, finding status, scan comparison
6. Custom checks
7. Reports, security tests, CI, README

## Quality & Workflow Rules
- **One phase at a time.** Stop after each phase and wait for user approval.
- No placeholders or fake results. Label any demo/sample data clearly.
- Test with sanitised sample Prowler output so automated tests do not require AWS credentials.
- Run tests and show actual results. Verify UI work in the browser with screenshots.
- Update `PROGRESS.md` after each phase.
