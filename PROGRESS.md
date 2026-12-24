# CloudGuard Progress Log

## Phase 1: Setup, Manual Prowler Run & JSON-OCSF Parser
- **Status:** Completed (local CLI verification + parser + tests; live AWS manual scan awaiting user AWS profile/approval if desired)
- **Key Decisions & Outputs:**
  - Created repository security hygiene ([.gitignore](.gitignore), [.env.example](.env.example)) and [AGENTS.md](AGENTS.md).
  - Installed `prowler==5.55.0` in isolated `prowler-venv` (Python `3.12.10`) and backend dependencies (`pydantic==2.14.4`, `pytest==8.4.2`) in `backend/.venv`.
  - Verified `prowler aws --help`, `prowler aws --list-services --no-banner`, `json_ocsf_file_suffix` (`.ocsf.json`), and Prowler's `OCSF` output mapper (`prowler/lib/outputs/ocsf/ocsf.py`).
  - Built Pydantic JSON-OCSF parser in [backend/app/parser/ocsf_parser.py](backend/app/parser/ocsf_parser.py) preserving Prowler `check_id` (`metadata.event_code`), `severity`, and `resource_id`, handling muted/manual/informational exclusions, enforcing output size limits, and generating deterministic finding fingerprints.
  - Added sanitised sample OCSF fixture ([backend/tests/fixtures/sample_ocsf.json](backend/tests/fixtures/sample_ocsf.json)) and tests ([backend/tests/test_ocsf_parser.py](backend/tests/test_ocsf_parser.py)).
  - **Test Results:** `6 passed in 0.59s` (`pytest -v`).

## Phase 2: FastAPI, Database & Login
- **Status:** Completed (API, 5-table schema, Alembic migration, JWT auth, Docker Compose Postgres config, and automated tests passing; live PostgreSQL instance not yet installed/running locally)
- **Key Decisions & Outputs:**
  - Configured runtime settings ([backend/app/core/config.py](backend/app/core/config.py)), salted `bcrypt` password hashing + `PyJWT` Bearer token helpers ([backend/app/core/security.py](backend/app/core/security.py)), and SQLAlchemy session dependency ([backend/app/db/session.py](backend/app/db/session.py)).
  - Created all 5 ORM models (`users`, `aws_accounts`, `scans`, `findings`, `reports`) under [backend/app/models/](backend/app/models/__init__.py) using portable `JSONType` (`JSONB` on PostgreSQL, `JSON` on SQLite tests) and check constraints for valid statuses.
  - Initialized Alembic ([backend/alembic.ini](backend/alembic.ini), [backend/alembic/env.py](backend/alembic/env.py)) with initial migration [0001_initial_schema.py](backend/alembic/versions/0001_initial_schema.py).
  - Implemented FastAPI app ([backend/app/main.py](backend/app/main.py)), `get_current_user` access-control dependency ([backend/app/api/deps.py](backend/app/api/deps.py)), and `/api/auth/register`, `/api/auth/login`, `/api/auth/me`, and `/api/health` ([backend/app/api/routes/auth.py](backend/app/api/routes/auth.py)).
  - Added [docker-compose.yml](docker-compose.yml) for PostgreSQL 16.
  - **Phase 2 Optimizations Applied:**
    - Constant-time login verification using a precomputed `DUMMY_PASSWORD_HASH` (prevents email-enumeration timing leaks) and `IntegrityError` handling on concurrent registrations.
    - Enforced `bcrypt` 72-UTF-8-byte boundary + letter/digit password validation in [backend/app/schemas/auth.py](backend/app/schemas/auth.py) and `SECRET_KEY` length/production-override guards in [backend/app/core/config.py](backend/app/core/config.py).
    - Added JWT `iss` (`cloudguard`) and `jti` claims with strict issuer verification.
    - Added composite database indexes (`ix_scans_account_status`, `ix_scans_user_created`, `ix_findings_scan_status_severity`, `ix_findings_account_fp_created`) across models and Alembic migration, PostgreSQL connection pool sizing + SQLite `PRAGMA foreign_keys=ON` parity in [backend/app/db/session.py](backend/app/db/session.py), and live `SELECT 1` DB verification (`503` on failure) in `/api/health`.
  - **Test Results:** `12 passed, 1 warning in 13.64s` (`pytest -v`).

## Phase 3: AWS Account Validation & Scan Worker
- **Status:** Completed
- **Key Decisions & Outputs:**
  - Added Alembic migration [0002_active_scan_unique_index.py](backend/alembic/versions/0002_active_scan_unique_index.py) (`uq_scans_active_account` partial unique index `WHERE status IN ('queued', 'running')`) to enforce one active scan per account at both API and DB levels.
  - Built strict AWS input validation schemas ([backend/app/schemas/account.py](backend/app/schemas/account.py), [backend/app/schemas/scan.py](backend/app/schemas/scan.py)) blocking leading `-` CLI flag injection, invalid Role ARNs, and invalid regions/services/checks.
  - Built read-only STS validation service ([backend/app/services/aws_validator.py](backend/app/services/aws_validator.py)) using `sts:GetCallerIdentity` and ephemeral `sts:AssumeRole` (never storing, logging, or returning credentials).
  - Implemented `/api/accounts`, `/api/accounts/validate`, `/api/accounts/{id}` ([backend/app/api/routes/accounts.py](backend/app/api/routes/accounts.py)) and `/api/scans`, `/api/scans/{id}` ([backend/app/api/routes/scans.py](backend/app/api/routes/scans.py)) with per-user ownership checks.
  - Built safe Prowler subprocess runner ([backend/app/services/prowler_runner.py](backend/app/services/prowler_runner.py)) with fixed binary path, explicit argument list (`shell=False`), timeout enforcement, exit code `0`/`3` handling, and output size limits, plus standalone scan worker ([backend/app/worker/scan_worker.py](backend/app/worker/scan_worker.py)) with atomic scan claiming (`claim_next_queued_scan`).
  - **Phase 3 Optimizations Applied:**
    - Sanitized Prowler subprocess environment via `build_safe_subprocess_env` (strips `SECRET_KEY`, `DATABASE_URL`, and unrelated host secrets), enforced output-dir containment & custom checks-folder checks, and added Windows `CREATE_NO_WINDOW`.
    - Added `recover_stale_scans` in the worker so crashed/timed-out `running` jobs automatically mark `failed` and release the account lock, switched finding writes to bulk `db.add_all()`, and made the worker polling loop interruptible in 0.25s slices.
    - Deduplicated `ScanScope` inputs (`regions`, `services`, `checks`), added 12-digit AWS account ID validation before DB persistence, added `GET /api/accounts/{id}` and `GET /api/scans` `status`/`limit`/`offset` pagination & filtering.
  - **Test Results:** `17 passed, 1 warning in 23.10s` (`pytest -v`, using mocked `boto3` STS, mocked Prowler subprocess, and sanitised `sample_ocsf.json` — zero AWS calls required).

## Phase 4: Dashboard & Findings Pages (CloudKavach Rebrand & Multi-Theme UI)
- **Status:** Completed
- **Key Decisions & Outputs:**
  - Rebranded platform UI and API metadata to **CloudKavach** (`app_name = "CloudKavach API"`, `jwt_issuer = "cloudkavach"`, `/api/health` service `cloudkavach-api`).
  - Implemented `GET /api/findings` (text search across title/check ID/resource ID/detail, severity/status/service/region/scan filters, muted-aware status filtering, pagination) and `GET /api/findings/{id}` ([backend/app/api/routes/findings.py](backend/app/api/routes/findings.py)) plus `GET /api/dashboard/summary` ([backend/app/api/routes/dashboard.py](backend/app/api/routes/dashboard.py)) including `status_breakdown` for outcome mix visualization, all strictly scoped to `current_user`.
  - Built multi-theme, Framer Motion-animated React + TypeScript + Vite + Tailwind CSS + Recharts frontend under [frontend/](frontend/package.json):
    - **5 Switchable Themes** ([ThemeContext.tsx](frontend/src/context/ThemeContext.tsx), [ThemeSwitcher.tsx](frontend/src/components/ThemeSwitcher.tsx), [index.css](frontend/src/index.css)): `Kavach Midnight`, `Royal Amethyst`, `Emerald Matrix`, `Crimson Tactical`, and `Arctic Frost` (Light), persisted in `localStorage` with Top Command Bar popover & Login pill selector.
    - **Motion & Custom Brand Craft** ([KavachLogo.tsx](frontend/src/components/KavachLogo.tsx), [Layout.tsx](frontend/src/components/Layout.tsx), [App.tsx](frontend/src/App.tsx)): custom geometric SVG shield emblem, `framer-motion` `layoutId` spring-sliding nav indicator, `AnimatePresence` page & drawer transitions, `MotionConfig reducedMotion="user"`, sticky Top Command Bar with quick findings search, and user avatar badge.
    - **Split-Panel Auth** ([LoginPage.tsx](frontend/src/pages/LoginPage.tsx), [AuthContext.tsx](frontend/src/context/AuthContext.tsx), [client.ts](frontend/src/api/client.ts)) with orbital shield emblem, 3-step pipeline cards, and spring-animated login/register tabs.
    - **Dashboard** ([DashboardPage.tsx](frontend/src/pages/DashboardPage.tsx), [ScoreRing.tsx](frontend/src/components/ScoreRing.tsx)): radar-ticked animated SVG `ScoreRing`, proportional severity distribution strip, interactive drill-down Recharts charts (Severity bar, Check Outcomes donut with centered count, Affected AWS Services gradient bar), and Recent Scans table.
    - **Findings** ([FindingsPage.tsx](frontend/src/pages/FindingsPage.tsx)): `layoutId` animated severity pills, search/result/service/region filters, pagination, and spring slide-over remediation drawer (`Escape`-closable) with copyable Check ID & Resource ARN feedback.
    - **AWS Accounts & Scans** ([AccountsPage.tsx](frontend/src/pages/AccountsPage.tsx)): zero-keys read-only STS banner, CLI profile / Role ARN + External ID setup, STS validation, and scan queueing.
  - Verified live CloudKavach UI, theme switching (`Kavach Midnight`, `Royal Amethyst`, `Arctic Frost`), drill-down filters, and drawer interactions in the browser against a clearly-labelled sample database seeded from `sample_ocsf.json` (`0` console errors, `0` HTTP `>= 400` network errors).
  - **Build & Test Results:** `tsc -b && vite build` succeeded (`dist/` built in 14.61s); `pytest -v` `18 passed, 1 warning in 12.87s`.

## Phase 5: Score, Finding Status Lifecycle & Scan Comparison
- **Status:** Completed
- **Key Decisions & Outputs:**
  - Implemented CloudKavach custom weighted security score model ([backend/app/services/scoring.py](backend/app/services/scoring.py)): `Critical=10`, `High=6`, `Medium=3`, `Low=1`; `Score = passed_weight / (passed_weight + failed_weight) * 100`; excludes `Informational`, `MANUAL`, and `MUTED`/`Suppressed` findings; returns `None` (`N/A`) when nothing is evaluated. Integrated into [scan_worker.py](backend/app/worker/scan_worker.py).
  - Implemented cross-scan workflow status persistence (`open`, `in_progress`, `resolved`, `accepted_risk`) and automatic reopening of `resolved` findings when they fail again in a subsequent scan ([scan_worker.py](backend/app/worker/scan_worker.py)), plus `PATCH /api/findings/{id}` ([findings.py](backend/app/api/routes/findings.py)) with strict per-user access control.
  - Implemented scan comparison engine ([backend/app/services/scan_compare.py](backend/app/services/scan_compare.py)) and `GET /api/scans/{id}/compare` ([scans.py](backend/app/api/routes/scans.py)) categorizing `new`, `fixed`, and `still_open`, strictly ensuring **failed or partial-scope scans never mark findings as fixed**.
  - Updated Frontend ([DashboardPage.tsx](frontend/src/pages/DashboardPage.tsx), [FindingsPage.tsx](frontend/src/pages/FindingsPage.tsx), [ComparePage.tsx](frontend/src/pages/ComparePage.tsx), [Layout.tsx](frontend/src/components/Layout.tsx)): live weighted ScoreRing + passed/failed weight breakdown, interactive workflow triage buttons & filter, and dedicated `/compare` page with failed/partial scan warning banners.
  - Verified Phase 5 UI flows in browser against a multi-scan sample database (`0` console errors, `0` post-auth network failures).
  - **Phase 5 Optimizations Applied:**
    - Batched `_load_prior_finding_state` in 500-fingerprint chunks with deterministic ordering (`created_at`, `completed_at`, `id`) in [scan_worker.py](backend/app/worker/scan_worker.py) so large scans never exceed SQLite's 999-parameter limit and tie-breaking is deterministic.
    - Optimized [scan_compare.py](backend/app/services/scan_compare.py) to project only 10 lightweight columns (skipping large description/remediation/JSONB blobs during diffs), sort diff buckets by severity (`Critical -> Informational`), and compute `score_delta`.
    - Added `Score` column to Dashboard Recent Scans ([DashboardPage.tsx](frontend/src/pages/DashboardPage.tsx)) and added `Score Delta` badge + inline diff search filter on [ComparePage.tsx](frontend/src/pages/ComparePage.tsx).
  - **Build & Test Results:** `tsc -b && vite build` succeeded (`dist/` built in 13.68s); `pytest -v` `20 passed, 1 warning in 14.86s` (including [test_phase5_scoring_lifecycle_compare.py](backend/tests/test_phase5_scoring_lifecycle_compare.py)).

## Phase 6: Custom Prowler Checks
- **Status:** Completed
- **Key Decisions & Outputs:**
  - Audited Prowler `5.55.0` (`prowler/lib/check/check.py`, `models.py`, and built-in AWS services) and confirmed `--checks-folder` loads check directories directly inside the folder and validates strict `CheckMetadata` rules (`RelatedUrl=""`, `Remediation.Recommendation.Url` empty or Prowler Hub, valid `Categories` & `CheckType`).
  - Implemented 3 read-only custom checks under [custom_checks/](custom_checks/):
    1. [sqs_queues_https_in_transit_policy](custom_checks/sqs_queues_https_in_transit_policy/sqs_queues_https_in_transit_policy.py) (`sqs`, `high`) — verifies SQS queue policies deny non-HTTPS requests (`aws:SecureTransport=false`).
    2. [sns_topics_https_in_transit_policy](custom_checks/sns_topics_https_in_transit_policy/sns_topics_https_in_transit_policy.py) (`sns`, `high`) — verifies SNS topic access policies deny non-HTTPS requests (`aws:SecureTransport=false`).
    3. [awslambda_function_reserved_concurrency_configured](custom_checks/awslambda_function_reserved_concurrency_configured/awslambda_function_reserved_concurrency_configured.py) (`awslambda`, `medium`) — flags Lambda functions missing `ReservedConcurrentExecutions` via read-only `lambda:GetFunctionConcurrency`.
  - Wired `prowler_custom_checks_dir` ([config.py](backend/app/core/config.py), [.env.example](.env.example)), `ScanScope.include_custom_checks` ([scan.py](backend/app/schemas/scan.py)), `--checks-folder` injection in [scan_worker.py](backend/app/worker/scan_worker.py), and UI toggle in [AccountsPage.tsx](frontend/src/pages/AccountsPage.tsx).
  - **Phase 6 Optimizations Applied:**
    - Hardened `sqs_queues_https_in_transit_policy` and `sns_topics_https_in_transit_policy` to require coverage of all core data-plane actions (`sqs:SendMessage` + `sqs:ReceiveMessage`; `sns:Publish` + `sns:Subscribe`), reject narrowed `Condition` blocks, and handle `BoolIfExists` + `NotAction`.
    - Parallelized `awslambda_function_reserved_concurrency_configured` with `ThreadPoolExecutor(max_workers=10)` and deterministic `(region, name)` ordering + graceful per-function error isolation.
    - Added fail-fast `validate_checks_folder` in [prowler_runner.py](backend/app/services/prowler_runner.py) and metadata-driven `GET /api/checks/custom` ([checks.py](backend/app/api/routes/checks.py)) rendered dynamically in [AccountsPage.tsx](frontend/src/pages/AccountsPage.tsx).
  - **Build & Test Results:** Frontend `tsc -b && vite build` built in `13.14s`; `pytest -v` `24 passed, 1 warning in 18.93s` (including real `prowler-venv` `load_custom_checks_metadata` + edge-case execution in [test_custom_checks.py](backend/tests/test_custom_checks.py)).

## Phase 7: Reports, Security Tests, CI & README
- **Status:** Completed
- **Key Decisions & Outputs:**
  - Built CSV (with `sanitize_csv_cell` formula-injection neutralization for leading `=`, `+`, `-`, `@`, `\t`, `\r`) and PDF (ReportLab executive summary, weighted score, severity table, and findings detail) report exporters in [report_generator.py](backend/app/services/report_generator.py) and [report.py](backend/app/schemas/report.py).
  - Implemented `GET /api/reports`, `POST /api/reports` (completed scans only), and `GET /api/reports/{id}` ([reports.py](backend/app/api/routes/reports.py)) enforcing JWT auth, per-user ownership, path containment inside `reports_output_dir`, and `X-Content-Type-Options: nosniff`.
  - Added authenticated Blob-based **Export CSV** and **Export PDF** controls on [DashboardPage.tsx](frontend/src/pages/DashboardPage.tsx) ([client.ts](frontend/src/api/client.ts), [api.ts](frontend/src/types/api.ts)).
  - Added security & report automated tests ([test_security_and_reports.py](backend/tests/test_security_and_reports.py)) covering formula injection, cross-user isolation, `shell=False` AST check, and path-traversal protection.
  - Added GitHub Actions CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)) and comprehensive [README.md](README.md).
  - Verified CSV & PDF exports and Custom Prowler Checks UI panel in the browser (`0` console errors, `0` HTTP `>= 400` responses).
  - **Build & Test Results:** Frontend `tsc -b && vite build` succeeded (`13.89s`); `pytest -v` `27 passed, 1 warning in 23.63s`.

## UI Transformation — Astryx Design System + Unslop Craft Pass (Completed)
- **Direction & Theme (`src/themes/cloudkavach.ts`):** Authored a custom built Astryx theme (`cloudkavachTheme`) extending `@astryxdesign/theme-neutral` with true-neutral graphite surfaces (`#0f0f10` / `#141415` / `#19191b`) in dark mode, daylight slate (`#f5f6f8` / `#ffffff`) in light mode, restrained 8% hairlines, `4/8/12/16px` nested radius scale, `Inter` + `JetBrains Mono` typography (`400`/`500` hierarchy with `tabular-nums`), and crisp `0.85` tempo motion.
- **CSS Cascade Layer Architecture (`src/layers.css`, `src/index.css`, `src/main.tsx`):** Configured explicit `@layer reset, theme, base, astryx-base, astryx-theme, components, utilities;` ordering ahead of app imports so Astryx component styles cleanly coexist with Tailwind CSS v4.
- **Component & Shell Refactor (`Layout`, `ThemeSwitcher`, `KavachLogo`, `Badges`, `ScoreRing`):**
  - Migrated navigation shell to Astryx `AppShell`, `TopNav`, `SideNav`, `TextInput` (`Ctrl K` shortcut wired), `Kbd`, and `SegmentedControl` theme mode switcher.
  - Replaced gradient/glow logo and `ScoreRing` blur orbs with flat architectural geometry and a solid semantic accent gauge.
  - Replaced glowing rounded-full pills with Astryx `Badge` (reserved for high-signal states like `Critical`/`FAIL`/`Failed`) and `StatusDot` + `Text` rows.
- **Page Refactors (`LoginPage`, `DashboardPage`, `FindingsPage`, `ComparePage`, `AccountsPage`):**
  - Applied Unslop's 9 ordered passes (Spacing, Color, Icons, Copy, Type, Layout, Details, Visuals, Motion), including a 2/3 primary bar chart + 1/3 ranked outcomes/severity breakdown on `DashboardPage`, Astryx `TabList`, `Selector`, `Table` (with `pixel`/`proportional` column budgets), `Pagination`, `Drawer` inspector, `Banner`, and `CheckboxInput`.
- **Verification:** `npm run build`, `npx astryx doctor` (`0` failures), `pytest -v` (`27 passed`), and live multi-route Playwright/browser verification across Dark & Light modes.
