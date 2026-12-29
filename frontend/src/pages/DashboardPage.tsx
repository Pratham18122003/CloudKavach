import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  Cloud,
  Coins,
  Database,
  Download,
  RefreshCw,
  ShieldCheck,
} from "lucide-react";
import { AnimatePresence, motion } from "framer-motion";
import { useNavigate } from "react-router-dom";
import {
  Area,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ComposedChart,
  Line,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Table, pixel, proportional } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useTheme } from "@astryxdesign/core/theme";
import { api, ApiError } from "../api/client";
import { AnimatedNumber } from "../components/AnimatedNumber";
import { ScanStatusBadge } from "../components/Badges";
import { ScoreRing } from "../components/ScoreRing";
import { useAppTheme } from "../context/ThemeContext";
import { CK_EASE } from "../lib/motion";
import type { DashboardSummary, ScanRecord } from "../types/api";

const SEVERITY_COLORS: Record<string, string> = {
  Critical: "#e5484d",
  High: "#d97706",
  Medium: "#f59e0b",
  Low: "#38bdf8",
  Informational: "#85858b",
};

const OUTCOME_COLORS: Record<string, string> = {
  FAIL: "#e5484d",
  PASS: "#10b981",
  MANUAL: "#d97706",
  MUTED: "#85858b",
};

const WORKFLOW_COLORS: Record<string, string> = {
  open: "#e5484d",
  in_progress: "#f59e0b",
  resolved: "#10b981",
  accepted_risk: "#38bdf8",
};

const WORKFLOW_LABELS: Record<string, string> = {
  open: "Open",
  in_progress: "In progress",
  resolved: "Resolved",
  accepted_risk: "Accepted risk",
};

const FINOPS_CATEGORY_LABELS: Record<string, string> = {
  idle_ec2: "Idle EC2",
  unattached_ebs: "Unattached EBS",
  gp2_to_gp3: "gp2 → gp3",
  stale_snapshot: "Stale Snapshots",
  missing_tags: "Missing Tags",
};

const SAMPLE_FALLBACK_SUMMARY: DashboardSummary = {
  total_accounts: 1,
  total_scans: 3,
  latest_scan: {
    id: "30000003-0000-4000-8000-000000000003",
    aws_account_id: "sample-aws-account",
    status: "completed",
    scan_scope: {
      regions: ["us-east-1", "us-west-2", "ap-south-1"],
      include_custom_checks: true,
      include_finops: true,
      finops_mode: "mock",
    },
    prowler_exit_code: 3,
    score: 84.6,
    passed_weight: 132,
    failed_weight: 24,
    total_findings: 34,
    failed_findings: 7,
    error_message: null,
    started_at: "2026-12-27T18:00:00Z",
    completed_at: "2026-12-27T18:02:14Z",
    created_at: "2026-12-27T18:00:00Z",
  },
  security_score: 84.6,
  total_findings: 34,
  failed_findings: 7,
  severity_breakdown: [
    { name: "Critical", count: 1 },
    { name: "High", count: 2 },
    { name: "Medium", count: 3 },
    { name: "Low", count: 1 },
    { name: "Informational", count: 0 },
  ],
  status_breakdown: [
    { name: "FAIL", count: 7 },
    { name: "PASS", count: 22 },
    { name: "MUTED", count: 3 },
    { name: "MANUAL", count: 2 },
  ],
  service_breakdown: [
    { name: "s3", count: 2 },
    { name: "iam", count: 2 },
    { name: "sqs", count: 1 },
    { name: "ec2", count: 1 },
    { name: "cloudtrail", count: 1 },
  ],
  region_breakdown: [
    { name: "us-east-1", count: 4 },
    { name: "us-west-2", count: 2 },
    { name: "ap-south-1", count: 1 },
  ],
  workflow_breakdown: [
    { name: "open", count: 4 },
    { name: "in_progress", count: 2 },
    { name: "accepted_risk", count: 1 },
    { name: "resolved", count: 0 },
  ],
  compliance_breakdown: [
    { name: "CIS-AWS-2.0", count: 5 },
    { name: "NIST-800-53", count: 4 },
    { name: "PCI-DSS-3.2.1", count: 3 },
    { name: "SOC2", count: 3 },
  ],
  finops_summary: {
    total_findings: 16,
    by_category: {
      unattached_ebs: 2,
      gp2_to_gp3: 2,
      stale_snapshot: 3,
      idle_ec2: 3,
      missing_tags: 6,
    },
    by_severity: { High: 4, Medium: 4, Low: 8 },
    savings_by_category: {
      idle_ec2: 112.05,
      unattached_ebs: 60.0,
      stale_snapshot: 51.0,
      gp2_to_gp3: 22.0,
    },
    tagged_resources_count: 8,
    untagged_resources_count: 6,
    tag_compliance_percent: 57.1,
    estimated_monthly_savings_usd: 245.05,
    estimated_annual_savings_usd: 2940.6,
    is_heuristic_estimate: true,
    estimate_disclaimer:
      "Heuristic monthly savings estimate using standard on-demand reference rates; not guaranteed AWS billing truth.",
    mode: "mock",
    regions_scanned: ["us-east-1", "us-west-2", "ap-south-1"],
  },
  scan_metadata: {
    is_sample_preview: true,
    duration_seconds: 138.0,
    exit_code_meaning: "3 (healthy scan; failing checks recorded)",
    score_weights: { Critical: 10, High: 6, Medium: 3, Low: 1 },
    evaluated_weight_total: 156,
    custom_checks_enabled: true,
    finops_mode: "mock",
    services_count: 5,
    regions_count: 3,
  },
  recent_scans: [],
  available_services: ["s3", "iam", "sqs", "ec2", "cloudtrail"],
  available_regions: ["us-east-1", "us-west-2", "ap-south-1"],
};

type ChartView = "services" | "severity" | "regions" | "trend";

function ChartTooltip({
  active,
  payload,
  label,
  unit,
}: {
  active?: boolean;
  payload?: Array<{
    name?: string;
    value?: number;
    dataKey?: string;
    payload?: { count?: number; fullId?: string };
  }>;
  label?: string;
  unit: string;
}) {
  if (!active || !payload || payload.length === 0) return null;
  const firstPayload = payload[0]?.payload;
  return (
    <div
      className="rounded-[8px] border border-[var(--color-border-emphasized)] bg-[var(--color-background-popover)] px-3 py-2 text-xs space-y-1"
      style={{ boxShadow: "0 8px 20px rgba(0, 0, 0, 0.28)" }}
    >
      {label && (
        <div className="font-mono text-[var(--color-text-secondary)]">
          {label}
          {firstPayload?.fullId ? ` · ${firstPayload.fullId}` : ""}
        </div>
      )}
      {payload.map((entry, idx) => {
        const val = entry.value ?? 0;
        let formatted = `${val} ${unit}`.trim();
        if (entry.dataKey === "score") {
          formatted = `Score: ${val}%`;
        } else if (entry.dataKey === "failed") {
          formatted = `Failed: ${val} checks`;
        } else if (entry.dataKey === "savings") {
          formatted = `~$${Number(val).toFixed(2)}/mo · ${firstPayload?.count ?? 0} findings`;
        }
        return (
          <div
            key={`${entry.name ?? "val"}-${idx}`}
            className="font-mono font-medium tabular-nums text-[var(--color-text-primary)]"
          >
            {formatted}
          </div>
        );
      })}
    </div>
  );
}

export function DashboardPage() {
  const navigate = useNavigate();
  const { token } = useTheme();
  const { paletteMeta } = useAppTheme();
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [sampleSummary, setSampleSummary] = useState<DashboardSummary>(SAMPLE_FALLBACK_SUMMARY);
  const [chartView, setChartView] = useState<ChartView>("services");
  const [showSamplePreview, setShowSamplePreview] = useState(true);
  const [loading, setLoading] = useState(true);
  const [seeding, setSeeding] = useState(false);
  const [exporting, setExporting] = useState<"csv" | "pdf" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const accentColor = paletteMeta.swatch;
  const axisTickColor = token("--color-text-secondary");

  const loadDashboard = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.getDashboardSummary(undefined, signal);
      setSummary(data);
      if (data.total_scans === 0) {
        api
          .getSampleDashboard(signal)
          .then((preview) => setSampleSummary(preview))
          .catch(() => undefined);
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      setError(err instanceof ApiError ? err.message : "Failed to load dashboard summary.");
    } finally {
      setLoading(false);
    }
  }, []);

  const handleSeedSampleWorkspace = async () => {
    setSeeding(true);
    setError(null);
    setNotice(null);
    try {
      const seeded = await api.seedSampleWorkspace();
      setSummary(seeded);
      setShowSamplePreview(false);
      setNotice(
        "Loaded sanitized sample audit workspace (1 Sandbox account + 2 completed scans + FinOps audit) into your database."
      );
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "Failed to load sample audit workspace."
      );
    } finally {
      setSeeding(false);
    }
  };

  const handleExport = useCallback(async (scanId: string, format: "csv" | "pdf") => {
    setExporting(format);
    setError(null);
    try {
      const report = await api.createReport(scanId, format);
      await api.downloadReport(report.id, `cloudkavach-scan-${scanId.slice(0, 8)}.${format}`);
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : `Failed to export ${format.toUpperCase()} report.`
      );
    } finally {
      setExporting(null);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void loadDashboard(controller.signal);
    return () => controller.abort();
  }, [loadDashboard]);

  const hasLiveScans = (summary?.total_scans ?? 0) > 0;
  const isPreviewMode = !hasLiveScans && showSamplePreview;
  const displaySummary = isPreviewMode ? sampleSummary : summary;

  const totalFailedInChart = useMemo(
    () => (displaySummary?.severity_breakdown ?? []).reduce((sum, b) => sum + b.count, 0),
    [displaySummary?.severity_breakdown]
  );

  const totalOutcomes = useMemo(
    () => (displaySummary?.status_breakdown ?? []).reduce((sum, b) => sum + b.count, 0),
    [displaySummary?.status_breakdown]
  );

  const activeChartData = useMemo(() => {
    if (chartView === "services") return displaySummary?.service_breakdown ?? [];
    if (chartView === "regions") return displaySummary?.region_breakdown ?? [];
    return displaySummary?.severity_breakdown ?? [];
  }, [chartView, displaySummary]);

  const trendData = useMemo(() => {
    const sourceScans = displaySummary?.recent_scans ?? [];
    return sourceScans
      .filter((s) => s.status === "completed" && s.score !== null)
      .slice()
      .reverse()
      .map((s, idx) => ({
        id: `#${idx + 1} · ${s.id.slice(0, 6)}`,
        fullId: s.id.slice(0, 8),
        score: Number((s.score ?? 0).toFixed(1)),
        failed: s.failed_findings,
      }));
  }, [displaySummary?.recent_scans]);

  const workflowDonutData = useMemo(
    () =>
      (displaySummary?.workflow_breakdown ?? [])
        .filter((b) => b.count > 0)
        .map((b) => ({
          name: WORKFLOW_LABELS[b.name] ?? b.name,
          rawKey: b.name,
          value: b.count,
          fill: WORKFLOW_COLORS[b.name] ?? "#85858b",
        })),
    [displaySummary?.workflow_breakdown]
  );

  const finopsCategorySeries = useMemo(() => {
    const savingsMap = displaySummary?.finops_summary?.savings_by_category ?? {};
    const countMap = displaySummary?.finops_summary?.by_category ?? {};
    return Object.keys(savingsMap)
      .map((key) => ({
        key,
        name: FINOPS_CATEGORY_LABELS[key] ?? key,
        savings: Number((savingsMap[key] ?? 0).toFixed(2)),
        count: countMap[key] ?? 0,
      }))
      .filter((row) => row.savings > 0)
      .sort((a, b) => b.savings - a.savings || b.count - a.count);
  }, [displaySummary?.finops_summary]);

  const scanColumns = useMemo(
    () => [
      {
        key: "id",
        header: "Scan ID",
        width: pixel(88),
        renderCell: (scan: ScanRecord) => (
          <span className="font-mono text-xs tabular-nums text-[var(--color-text-secondary)]">
            {scan.id.slice(0, 8)}
          </span>
        ),
      },
      {
        key: "status",
        header: "Status",
        width: pixel(118),
        renderCell: (scan: ScanRecord) => <ScanStatusBadge value={scan.status} />,
      },
      {
        key: "score",
        header: "Score",
        width: pixel(76),
        align: "end" as const,
        renderCell: (scan: ScanRecord) => (
          <span className="font-mono text-xs font-medium tabular-nums text-[var(--color-text-primary)]">
            {scan.score !== null ? `${scan.score.toFixed(1)}%` : "N/A"}
          </span>
        ),
      },
      {
        key: "counts",
        header: "Failed / Total",
        width: pixel(104),
        align: "end" as const,
        renderCell: (scan: ScanRecord) => (
          <span className="font-mono text-xs tabular-nums text-[var(--color-text-primary)]">
            {scan.failed_findings} / {scan.total_findings}
          </span>
        ),
      },
      {
        key: "finops",
        header: "FinOps est.",
        width: pixel(106),
        align: "end" as const,
        renderCell: (scan: ScanRecord) => {
          const est = scan.finops_report?.summary?.estimated_monthly_savings_usd;
          return (
            <span className="font-mono text-xs tabular-nums text-[var(--color-text-secondary)]">
              {typeof est === "number" ? `~$${est.toFixed(0)}/mo` : "—"}
            </span>
          );
        },
      },
      {
        key: "created_at",
        header: "Created",
        width: proportional(1, { minWidth: 120 }),
        renderCell: (scan: ScanRecord) => (
          <span className="text-xs tabular-nums text-[var(--color-text-secondary)]">
            {new Date(scan.created_at).toLocaleString()}
          </span>
        ),
      },
      {
        key: "actions",
        header: "Actions",
        width: pixel(280),
        align: "end" as const,
        renderCell: (scan: ScanRecord) => (
          <div className="inline-flex items-center justify-end gap-1 whitespace-nowrap">
            {scan.status === "completed" && !isPreviewMode && (
              <>
                <Button
                  label="CSV"
                  variant="ghost"
                  size="sm"
                  onClick={() => void handleExport(scan.id, "csv")}
                />
                <Button
                  label="PDF"
                  variant="ghost"
                  size="sm"
                  onClick={() => void handleExport(scan.id, "pdf")}
                />
              </>
            )}
            <Button
              label="Compare"
              variant="ghost"
              size="sm"
              onClick={() => navigate(isPreviewMode ? "/accounts" : `/compare?scan_id=${scan.id}`)}
            />
            <Button
              label="Findings"
              variant="secondary"
              size="sm"
              endContent={<ArrowUpRight size={13} strokeWidth={1.5} aria-hidden="true" />}
              onClick={() =>
                navigate(isPreviewMode ? "/accounts" : `/findings?scan_id=${scan.id}`)
              }
            />
          </div>
        ),
      },
    ],
    [handleExport, isPreviewMode, navigate]
  );

  if (loading && !summary) {
    return (
      <div className="space-y-6">
        <Skeleton width={260} height={36} />
        <Skeleton width="100%" height={180} />
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="lg:col-span-2">
            <Skeleton width="100%" height={340} />
          </div>
          <Skeleton width="100%" height={340} />
        </div>
      </div>
    );
  }

  const meta = displaySummary?.scan_metadata;
  const finopsSummary = displaySummary?.finops_summary;
  const complianceBuckets = displaySummary?.compliance_breakdown ?? [];
  const maxComplianceCount = Math.max(1, ...complianceBuckets.map((c) => c.count));

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <Heading level={1} weight="medium">
            Posture & FinOps overview
          </Heading>
          <Text size="sm" color="secondary">
            Weighted Prowler OCSF posture telemetry, compliance coverage, and heuristic FinOps savings
          </Text>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {summary?.latest_scan && summary.latest_scan.status === "completed" && (
            <>
              <Button
                label={exporting === "csv" ? "Exporting" : "Export CSV"}
                variant="secondary"
                size="sm"
                isLoading={exporting === "csv"}
                icon={<Download size={15} strokeWidth={1.5} aria-hidden="true" />}
                onClick={() => void handleExport(summary.latest_scan!.id, "csv")}
              />
              <Button
                label={exporting === "pdf" ? "Generating" : "Export PDF"}
                variant="secondary"
                size="sm"
                isLoading={exporting === "pdf"}
                icon={<Download size={15} strokeWidth={1.5} aria-hidden="true" />}
                onClick={() => void handleExport(summary.latest_scan!.id, "pdf")}
              />
            </>
          )}
          {!hasLiveScans && (
            <>
              <Button
                label={seeding ? "Loading sample..." : "Load sample workspace"}
                variant="secondary"
                size="sm"
                isLoading={seeding}
                icon={<Database size={15} strokeWidth={1.5} aria-hidden="true" />}
                onClick={() => void handleSeedSampleWorkspace()}
              />
              <Button
                label={showSamplePreview ? "Show live empty state" : "Show sample preview"}
                variant="ghost"
                size="sm"
                onClick={() => setShowSamplePreview((prev) => !prev)}
              />
            </>
          )}
          <Button
            label="Refresh"
            variant="secondary"
            size="sm"
            isLoading={loading}
            icon={<RefreshCw size={15} strokeWidth={1.5} aria-hidden="true" />}
            onClick={() => void loadDashboard()}
          />
          <Button
            label="FinOps explorer"
            variant="primary"
            size="sm"
            icon={<Coins size={15} strokeWidth={1.5} aria-hidden="true" />}
            onClick={() => navigate("/finops")}
          />
        </div>
      </div>

      {notice && <Banner status="success" title={notice} />}
      {error && <Banner status="error" title={error} />}

      {isPreviewMode && (
        <Banner
          status="info"
          title="Sample Prowler OCSF + FinOps preview — not live AWS data"
          description="Use 'Load sample workspace' to populate PostgreSQL with interactive OCSF & FinOps records for Findings, Compare, and Reports, or connect a read-only AWS account."
        />
      )}

      {/* Hero Posture Instrument + 4-card Stat Grid */}
      <section className="ck-panel ck-instrument rounded-[16px] p-6 flex flex-col xl:flex-row xl:items-center xl:justify-between gap-6">
        <div className="flex flex-col sm:flex-row sm:items-center gap-6 min-w-0 flex-1">
          <ScoreRing score={displaySummary?.security_score ?? null} size={160} />

          <div className="min-w-0 flex-1 space-y-3">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-xs text-[var(--color-text-secondary)]">
                {isPreviewMode ? "Sample OCSF + FinOps telemetry" : "CloudKavach weighted model"}
              </span>
              {displaySummary?.latest_scan && (
                <ScanStatusBadge value={displaySummary.latest_scan.status} />
              )}
              {meta?.custom_checks_enabled && (
                <Badge variant="neutral" label="3 custom checks" />
              )}
            </div>

            <div>
              <Heading level={2} weight="medium">
                {isPreviewMode
                  ? "Sample audit baseline · preview"
                  : displaySummary?.latest_scan
                  ? `Latest audit · ${displaySummary.latest_scan.id.slice(0, 8)}`
                  : "Awaiting first completed scan"}
              </Heading>
              <Text size="sm" color="secondary" display="block">
                {displaySummary?.security_score === null
                  ? "Score displays N/A until weighted checks (Critical 10, High 6, Medium 3, Low 1) are evaluated. Informational, manual, and muted results are excluded."
                  : `Passed weight ${displaySummary?.latest_scan?.passed_weight ?? 0} vs Failed weight ${displaySummary?.latest_scan?.failed_weight ?? 0} · Info, manual, and muted results excluded.`}
              </Text>
            </div>

            {totalFailedInChart > 0 && (
              <div className="space-y-1.5 max-w-xl">
                <div className="flex items-center justify-between text-xs text-[var(--color-text-secondary)]">
                  <span>Failed severity distribution</span>
                  <span className="font-mono tabular-nums">
                    {totalFailedInChart} non-muted failures
                  </span>
                </div>
                <div className="ck-well h-2.5 w-full rounded-full overflow-hidden flex">
                  {(displaySummary?.severity_breakdown ?? []).map((sev) => {
                    if (sev.count === 0) return null;
                    const widthPct = (sev.count / totalFailedInChart) * 100;
                    return (
                      <motion.div
                        key={sev.name}
                        initial={{ width: 0 }}
                        animate={{ width: `${widthPct}%` }}
                        transition={{ duration: 0.6, ease: CK_EASE }}
                        title={`${sev.name}: ${sev.count}`}
                        style={{
                          backgroundColor: SEVERITY_COLORS[sev.name] ?? "#85858b",
                        }}
                      />
                    );
                  })}
                </div>
              </div>
            )}
          </div>
        </div>

        {/* 2x2 Stat Cards */}
        <div className="grid grid-cols-2 sm:grid-cols-4 xl:grid-cols-2 gap-3 xl:w-[390px] shrink-0">
          <motion.button
            type="button"
            whileTap={{ scale: 0.985 }}
            transition={{ duration: 0.14, ease: CK_EASE }}
            onClick={() => navigate(isPreviewMode ? "/accounts" : "/findings?status_code=FAIL")}
            className="ck-panel ck-panel-interactive rounded-[12px] p-4 text-left cursor-pointer group"
          >
            <div className="flex items-center justify-between text-xs text-[var(--color-text-secondary)]">
              <span>Failed</span>
              <AlertTriangle
                size={15}
                strokeWidth={1.5}
                className="text-[var(--color-text-error)]"
                aria-hidden="true"
              />
            </div>
            <div className="mt-2 text-[26px] leading-none font-medium tracking-tight text-[var(--color-text-primary)]">
              <AnimatedNumber value={displaySummary?.failed_findings ?? 0} />
            </div>
            <div className="mt-1.5 flex items-center justify-between text-xs tabular-nums text-[var(--color-text-secondary)]">
              <span>of {displaySummary?.total_findings ?? 0}</span>
              <ArrowUpRight
                size={13}
                strokeWidth={1.5}
                className="text-[var(--color-icon-secondary)] group-hover:text-[var(--color-text-primary)] transition-colors"
                aria-hidden="true"
              />
            </div>
          </motion.button>

          <motion.button
            type="button"
            whileTap={{ scale: 0.985 }}
            transition={{ duration: 0.14, ease: CK_EASE }}
            onClick={() => navigate("/finops")}
            className="ck-panel ck-panel-interactive rounded-[12px] p-4 text-left cursor-pointer group"
          >
            <div className="flex items-center justify-between text-xs text-[var(--color-text-secondary)]">
              <span>Est. savings</span>
              <Coins
                size={15}
                strokeWidth={1.5}
                className="text-[var(--color-icon-accent)]"
                aria-hidden="true"
              />
            </div>
            <div className="mt-2 text-[24px] leading-none font-medium tracking-tight tabular-nums text-[var(--color-text-primary)]">
              {finopsSummary
                ? `~$${Math.round(finopsSummary.estimated_monthly_savings_usd)}`
                : "—"}
            </div>
            <div className="mt-1.5 flex items-center justify-between text-xs text-[var(--color-text-secondary)]">
              <span>{finopsSummary ? "Heuristic /mo" : "Enable FinOps"}</span>
              <ArrowUpRight
                size={13}
                strokeWidth={1.5}
                className="text-[var(--color-icon-secondary)] group-hover:text-[var(--color-text-primary)] transition-colors"
                aria-hidden="true"
              />
            </div>
          </motion.button>

          <motion.button
            type="button"
            whileTap={{ scale: 0.985 }}
            transition={{ duration: 0.14, ease: CK_EASE }}
            onClick={() => navigate("/accounts")}
            className="ck-panel ck-panel-interactive rounded-[12px] p-4 text-left cursor-pointer group"
          >
            <div className="flex items-center justify-between text-xs text-[var(--color-text-secondary)]">
              <span>Accounts</span>
              <Cloud size={15} strokeWidth={1.5} className="text-[var(--color-icon-secondary)]" aria-hidden="true" />
            </div>
            <div className="mt-2 text-[26px] leading-none font-medium tracking-tight text-[var(--color-text-primary)]">
              <AnimatedNumber value={displaySummary?.total_accounts ?? 0} />
            </div>
            <div className="mt-1.5 flex items-center justify-between text-xs text-[var(--color-text-secondary)]">
              <span>{displaySummary?.available_regions.length ?? 0} regions</span>
              <ArrowUpRight
                size={13}
                strokeWidth={1.5}
                className="text-[var(--color-icon-secondary)] group-hover:text-[var(--color-text-primary)] transition-colors"
                aria-hidden="true"
              />
            </div>
          </motion.button>

          <div className="ck-panel rounded-[12px] p-4">
            <div className="flex items-center justify-between text-xs text-[var(--color-text-secondary)]">
              <span>Scans</span>
              <Activity size={15} strokeWidth={1.5} className="text-[var(--color-icon-secondary)]" aria-hidden="true" />
            </div>
            <div className="mt-2 text-[26px] leading-none font-medium tracking-tight text-[var(--color-text-primary)]">
              <AnimatedNumber value={displaySummary?.total_scans ?? 0} />
            </div>
            <div className="mt-1.5 text-xs text-[var(--color-text-secondary)] truncate">
              {meta?.duration_seconds !== null && meta?.duration_seconds !== undefined
                ? `${meta.duration_seconds}s last run`
                : isPreviewMode
                ? "Sample"
                : displaySummary?.latest_scan?.status ?? "None"}
            </div>
          </div>
        </div>
      </section>

      {/* Primary Telemetry Row: 2/3 Multi-View Chart + 1/3 Outcomes */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <section className="lg:col-span-2 ck-panel rounded-[14px] p-5">
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 mb-4">
            <div>
              <Heading level={2} weight="medium">
                {chartView === "services"
                  ? "Affected AWS services"
                  : chartView === "severity"
                  ? "Failures by severity"
                  : chartView === "regions"
                  ? "Failures by AWS region"
                  : "Posture score & failure trend"}
              </Heading>
              <Text size="xsm" color="secondary">
                {chartView === "trend"
                  ? "Score trajectory vs failed findings count across completed audits"
                  : isPreviewMode
                  ? "Sample OCSF distribution across services, severity tiers, and regions"
                  : "Click any bar to inspect matching findings"}
              </Text>
            </div>

            <SegmentedControl
              label="Telemetry view"
              size="sm"
              value={chartView}
              onChange={(next) => setChartView(next as ChartView)}
            >
              <SegmentedControlItem value="services" label="Services" />
              <SegmentedControlItem value="severity" label="Severity" />
              <SegmentedControlItem value="regions" label="Regions" />
              <SegmentedControlItem value="trend" label="Trend" />
            </SegmentedControl>
          </div>

          <AnimatePresence mode="wait">
            <motion.div
              key={`${chartView}-${isPreviewMode ? "sample" : "live"}`}
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -4 }}
              transition={{ duration: 0.18, ease: CK_EASE }}
            >
              {chartView === "trend" ? (
                trendData.length > 0 ? (
                  <div className="h-72 w-full">
                    <ResponsiveContainer width="100%" height="100%">
                      <ComposedChart data={trendData} margin={{ top: 10, right: 12, left: -12, bottom: 0 }}>
                        <defs>
                          <linearGradient id="ckTrendArea" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="0%" stopColor={accentColor} stopOpacity={0.22} />
                            <stop offset="100%" stopColor={accentColor} stopOpacity={0.01} />
                          </linearGradient>
                        </defs>
                        <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="var(--color-border)" />
                        <XAxis
                          dataKey="id"
                          stroke={axisTickColor}
                          tick={{ fill: axisTickColor, fontSize: 12, fontFamily: "IBM Plex Mono" }}
                          axisLine={false}
                          tickLine={false}
                        />
                        <YAxis
                          yAxisId="left"
                          domain={[0, 100]}
                          stroke={axisTickColor}
                          tick={{ fill: axisTickColor, fontSize: 12, fontFamily: "IBM Plex Mono" }}
                          axisLine={false}
                          tickLine={false}
                        />
                        <YAxis
                          yAxisId="right"
                          orientation="right"
                          domain={[0, (dataMax: number) => Math.max(4, (dataMax || 0) + 2)]}
                          allowDecimals={false}
                          stroke={axisTickColor}
                          tick={{ fill: axisTickColor, fontSize: 12, fontFamily: "IBM Plex Mono" }}
                          axisLine={false}
                          tickLine={false}
                        />
                        <Tooltip content={<ChartTooltip unit="" />} />
                        <Area
                          yAxisId="left"
                          type="monotone"
                          dataKey="score"
                          name="Score %"
                          stroke={accentColor}
                          strokeWidth={2}
                          fill="url(#ckTrendArea)"
                          animationDuration={550}
                        />
                        <Line
                          yAxisId="right"
                          type="monotone"
                          dataKey="failed"
                          name="Failed checks"
                          stroke="#e5484d"
                          strokeWidth={2}
                          dot={{ r: 3.5, fill: "#e5484d" }}
                          animationDuration={550}
                        />
                      </ComposedChart>
                    </ResponsiveContainer>
                  </div>
                ) : (
                  <div className="h-72 flex items-center justify-center text-sm text-[var(--color-text-secondary)]">
                    Complete a scan to plot posture trend history.
                  </div>
                )
              ) : displaySummary?.latest_scan && activeChartData.length > 0 ? (
                <div className="h-72 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={activeChartData} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                      <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="var(--color-border)" />
                      <XAxis
                        dataKey="name"
                        stroke={axisTickColor}
                        tick={{ fill: axisTickColor, fontSize: 12, fontFamily: "IBM Plex Mono" }}
                        axisLine={false}
                        tickLine={false}
                      />
                      <YAxis
                        allowDecimals={false}
                        stroke={axisTickColor}
                        tick={{ fill: axisTickColor, fontSize: 12, fontFamily: "IBM Plex Mono" }}
                        axisLine={false}
                        tickLine={false}
                      />
                      <Tooltip
                        cursor={{ fill: "var(--color-overlay-hover)" }}
                        content={<ChartTooltip unit="failed" />}
                      />
                      <Bar
                        dataKey="count"
                        maxBarSize={56}
                        radius={[6, 6, 0, 0]}
                        animationDuration={520}
                        className={isPreviewMode ? "" : "cursor-pointer"}
                        onClick={(entry) => {
                          if (isPreviewMode || !entry?.name) return;
                          const param =
                            chartView === "services"
                              ? "service"
                              : chartView === "regions"
                              ? "region"
                              : "severity";
                          navigate(`/findings?${param}=${encodeURIComponent(String(entry.name))}`);
                        }}
                      >
                        {activeChartData.map((entry) => (
                          <Cell
                            key={entry.name}
                            fill={
                              chartView === "severity"
                                ? SEVERITY_COLORS[entry.name] ?? accentColor
                                : accentColor
                            }
                          />
                        ))}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              ) : (
                <div className="h-72 flex items-center justify-center text-sm text-[var(--color-text-secondary)]">
                  Run a scan to inspect service, severity, and regional telemetry.
                </div>
              )}
            </motion.div>
          </AnimatePresence>
        </section>

        {/* Ranked Check Outcomes List */}
        <section className="ck-panel rounded-[14px] p-5 flex flex-col justify-between gap-4">
          <div className="flex items-start justify-between gap-2">
            <div>
              <Heading level={2} weight="medium">
                Check outcomes
              </Heading>
              <Text size="xsm" color="secondary">
                {isPreviewMode ? "Sample outcome breakdown" : "Select an outcome to filter findings"}
              </Text>
            </div>
            <span className="font-mono text-xs tabular-nums text-[var(--color-text-secondary)]">
              {displaySummary?.total_findings ?? 0} total
            </span>
          </div>

          <div className="space-y-3 flex-1 flex flex-col justify-center">
            {(displaySummary?.status_breakdown ?? []).map((bucket) => {
              const pct = totalOutcomes > 0 ? Math.round((bucket.count / totalOutcomes) * 100) : 0;
              const barColor = OUTCOME_COLORS[bucket.name] ?? "#85858b";
              return (
                <motion.button
                  key={bucket.name}
                  type="button"
                  whileTap={{ scale: 0.99 }}
                  transition={{ duration: 0.14, ease: CK_EASE }}
                  onClick={() =>
                    navigate(
                      isPreviewMode ? "/accounts" : `/findings?status_code=${bucket.name}`
                    )
                  }
                  className="ck-well w-full rounded-[8px] p-3 text-left hover:border-[var(--color-border-emphasized)] transition-colors cursor-pointer space-y-2"
                >
                  <div className="flex items-center justify-between text-xs">
                    <span className="inline-flex items-center gap-2 font-medium text-[var(--color-text-primary)]">
                      <span
                        className="h-2 w-2 rounded-full"
                        style={{ backgroundColor: barColor }}
                        aria-hidden="true"
                      />
                      {bucket.name}
                    </span>
                    <span className="font-mono tabular-nums text-[var(--color-text-secondary)]">
                      <strong className="font-medium text-[var(--color-text-primary)]">
                        {bucket.count}
                      </strong>{" "}
                      ({pct}%)
                    </span>
                  </div>
                  <div className="h-1.5 w-full rounded-full bg-[var(--color-track)] overflow-hidden">
                    <motion.div
                      initial={{ width: 0 }}
                      animate={{ width: `${pct}%` }}
                      transition={{ duration: 0.55, ease: CK_EASE }}
                      className="h-full rounded-full"
                      style={{ backgroundColor: barColor }}
                    />
                  </div>
                </motion.button>
              );
            })}
          </div>
        </section>
      </div>

      {/* Secondary Analytics Row: Workflow Donut + Compliance Coverage + FinOps Waste Categories + Scan Metadata */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Workflow Triage Donut + Compliance Frameworks */}
        <section className="ck-panel rounded-[14px] p-5 space-y-5">
          <div>
            <Heading level={2} weight="medium">
              Triage workflow & compliance
            </Heading>
            <Text size="xsm" color="secondary">
              Remediation state on failing checks and impacted benchmark frameworks
            </Text>
          </div>

          {workflowDonutData.length > 0 ? (
            <div className="flex items-center gap-4">
              <div className="h-36 w-36 shrink-0">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={workflowDonutData}
                      dataKey="value"
                      nameKey="name"
                      innerRadius={38}
                      outerRadius={60}
                      paddingAngle={3}
                    >
                      {workflowDonutData.map((item) => (
                        <Cell key={item.rawKey} fill={item.fill} />
                      ))}
                    </Pie>
                    <Tooltip content={<ChartTooltip unit="findings" />} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <div className="flex-1 space-y-2 text-xs">
                {workflowDonutData.map((item) => (
                  <button
                    key={item.rawKey}
                    type="button"
                    onClick={() =>
                      navigate(
                        isPreviewMode ? "/accounts" : `/findings?workflow_status=${item.rawKey}`
                      )
                    }
                    className="w-full flex items-center justify-between hover:text-[var(--color-text-primary)] text-[var(--color-text-secondary)] cursor-pointer"
                  >
                    <span className="inline-flex items-center gap-2">
                      <span
                        className="h-2 w-2 rounded-full"
                        style={{ backgroundColor: item.fill }}
                        aria-hidden="true"
                      />
                      <span>{item.name}</span>
                    </span>
                    <span className="font-mono tabular-nums text-[var(--color-text-primary)]">
                      {item.value}
                    </span>
                  </button>
                ))}
              </div>
            </div>
          ) : (
            <div className="py-4 text-xs text-[var(--color-text-secondary)]">
              No failing findings awaiting triage on the selected scan.
            </div>
          )}

          {complianceBuckets.length > 0 && (
            <div className="pt-3 border-t border-[var(--color-border)] space-y-2.5">
              <div className="text-xs font-medium text-[var(--color-text-secondary)]">
                Impacted compliance frameworks
              </div>
              {complianceBuckets.map((comp) => (
                <div key={comp.name} className="space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-mono text-[var(--color-text-primary)]">{comp.name}</span>
                    <span className="font-mono tabular-nums text-[var(--color-text-secondary)]">
                      {comp.count} failed checks
                    </span>
                  </div>
                  <div className="h-1.5 w-full rounded-full bg-[var(--color-track)] overflow-hidden">
                    <div
                      className="h-full rounded-full"
                      style={{
                        width: `${Math.round((comp.count / maxComplianceCount) * 100)}%`,
                        backgroundColor: accentColor,
                      }}
                    />
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>

        {/* FinOps Waste Savings Chart */}
        <section className="ck-panel rounded-[14px] p-5 flex flex-col justify-between gap-4">
          <div className="flex items-start justify-between gap-2">
            <div>
              <Heading level={2} weight="medium">
                FinOps waste breakdown
              </Heading>
              <Text size="xsm" color="secondary">
                {finopsSummary
                  ? `Heuristic ~$${finopsSummary.estimated_monthly_savings_usd.toFixed(2)}/mo · Tag compliance ${finopsSummary.tag_compliance_percent ?? 100}%`
                  : "Enable FinOps during scan or open FinOps Explorer"}
              </Text>
            </div>
            <Link
              href="/finops"
              onClick={(e) => {
                e.preventDefault();
                navigate("/finops");
              }}
            >
              Details
            </Link>
          </div>

          {finopsCategorySeries.length > 0 ? (
            <div className="h-52 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={finopsCategorySeries}
                  layout="vertical"
                  margin={{ top: 4, right: 12, left: 10, bottom: 0 }}
                >
                  <CartesianGrid strokeDasharray="3 3" horizontal={false} stroke="var(--color-border)" />
                  <XAxis
                    type="number"
                    stroke={axisTickColor}
                    tick={{ fill: axisTickColor, fontSize: 11, fontFamily: "IBM Plex Mono" }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <YAxis
                    type="category"
                    dataKey="name"
                    width={102}
                    stroke={axisTickColor}
                    tick={{ fill: axisTickColor, fontSize: 11 }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip
                    cursor={{ fill: "var(--color-overlay-hover)" }}
                    content={<ChartTooltip unit="USD/mo" />}
                  />
                  <Bar
                    dataKey="savings"
                    fill="#10b981"
                    radius={[0, 6, 6, 0]}
                    maxBarSize={24}
                    animationDuration={500}
                  />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="h-52 flex items-center justify-center text-xs text-[var(--color-text-secondary)]">
              No FinOps report attached to latest scan. Visit FinOps explorer for offline or live audit.
            </div>
          )}

          <div className="text-[11px] text-[var(--color-text-secondary)] border-t border-[var(--color-border)] pt-2.5">
            {finopsSummary?.estimate_disclaimer ??
              "Savings use heuristic on-demand reference rates; verify against AWS Cost Explorer."}
          </div>
        </section>

        {/* Audit Execution Metadata Card */}
        <section className="ck-panel rounded-[14px] p-5 flex flex-col justify-between gap-4">
          <div className="flex items-start justify-between gap-2">
            <div>
              <Heading level={2} weight="medium">
                Scan telemetry metadata
              </Heading>
              <Text size="xsm" color="secondary">
                Scanner runtime, scoring weights, and coverage footprint
              </Text>
            </div>
            <ShieldCheck size={18} strokeWidth={1.5} className="text-[var(--color-icon-accent)]" />
          </div>

          <div className="grid grid-cols-2 gap-2.5 text-xs">
            <div className="ck-well rounded-[8px] p-3">
              <div className="text-[var(--color-text-secondary)]">Runner exit code</div>
              <div className="mt-1 font-mono text-[var(--color-text-primary)]">
                {meta?.exit_code_meaning ?? "Pending"}
              </div>
            </div>
            <div className="ck-well rounded-[8px] p-3">
              <div className="text-[var(--color-text-secondary)]">Evaluated weight</div>
              <div className="mt-1 font-mono tabular-nums text-[var(--color-text-primary)]">
                {meta?.evaluated_weight_total ?? 0} pts
              </div>
            </div>
            <div className="ck-well rounded-[8px] p-3">
              <div className="text-[var(--color-text-secondary)]">Coverage</div>
              <div className="mt-1 font-mono tabular-nums text-[var(--color-text-primary)]">
                {meta?.services_count ?? 0} svcs · {meta?.regions_count ?? 0} regions
              </div>
            </div>
            <div className="ck-well rounded-[8px] p-3">
              <div className="text-[var(--color-text-secondary)]">FinOps scope</div>
              <div className="mt-1 font-mono uppercase text-[var(--color-text-primary)]">
                {meta?.finops_mode ?? "off"}
              </div>
            </div>
          </div>

          <div className="rounded-[8px] border border-[var(--color-border)] bg-[var(--color-background-muted)] px-3 py-2.5 text-xs space-y-1">
            <div className="font-medium text-[var(--color-text-primary)]">Score weights</div>
            <div className="font-mono text-[11px] text-[var(--color-text-secondary)]">
              Critical 10 · High 6 · Medium 3 · Low 1 · Excludes Info/Manual/Muted
            </div>
          </div>
        </section>
      </div>

      {/* Recent Scans Table */}
      <section className="ck-panel rounded-[14px] overflow-hidden">
        <div className="flex items-center justify-between px-5 py-4 border-b border-[var(--color-border)]">
          <div>
            <Heading level={2} weight="medium">
              Recent scans
            </Heading>
            <Text size="xsm" color="secondary">
              Asynchronous Prowler worker runs
            </Text>
          </div>
          <Link
            href="/findings"
            onClick={(e) => {
              e.preventDefault();
              navigate("/findings");
            }}
          >
            Browse all findings
          </Link>
        </div>

        <Table
          data={displaySummary?.recent_scans ?? []}
          columns={scanColumns}
          idKey="id"
          density="balanced"
          hasHover
          emptyState={
            <div className="py-8 flex flex-col items-center justify-center gap-3 text-center">
              <Text size="sm" color="secondary">
                No scans recorded in your workspace yet.
              </Text>
              <div className="flex items-center gap-2">
                <Button
                  label="Load sample workspace"
                  variant="secondary"
                  size="sm"
                  icon={<Database size={14} strokeWidth={1.5} aria-hidden="true" />}
                  onClick={() => void handleSeedSampleWorkspace()}
                />
                <Button
                  label="Configure AWS account"
                  variant="primary"
                  size="sm"
                  icon={<Cloud size={14} strokeWidth={1.5} aria-hidden="true" />}
                  onClick={() => navigate("/accounts")}
                />
              </div>
            </div>
          }
        />
      </section>
    </div>
  );
}
