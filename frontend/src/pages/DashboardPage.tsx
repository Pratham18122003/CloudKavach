import { useEffect, useState } from "react";
import { Activity, AlertTriangle, ArrowUpRight, Cloud, Download, RefreshCw } from "lucide-react";
import { AnimatePresence, motion } from "framer-motion";
import { useNavigate } from "react-router-dom";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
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
import { CK_EASE, ckStagger } from "../lib/motion";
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

const SAMPLE_PREVIEW_SUMMARY: DashboardSummary = {
  total_accounts: 1,
  total_scans: 3,
  latest_scan: {
    id: "sample01-ocsf-preview",
    aws_account_id: "sample-aws-account",
    status: "completed",
    scan_scope: { include_custom_checks: true },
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
  recent_scans: [],
  available_services: ["s3", "iam", "sqs", "ec2", "cloudtrail"],
  available_regions: ["us-east-1", "ap-south-1"],
};

const SAMPLE_TREND_DATA = [
  { id: "run-01", score: 71.4, failed: 11 },
  { id: "run-02", score: 78.9, failed: 9 },
  { id: "run-03", score: 84.6, failed: 7 },
];

type ChartView = "services" | "severity" | "trend";

function ChartTooltip({
  active,
  payload,
  label,
  unit,
}: {
  active?: boolean;
  payload?: Array<{ value?: number }>;
  label?: string;
  unit: string;
}) {
  if (!active || !payload || payload.length === 0) return null;
  const val = payload[0]?.value ?? 0;
  return (
    <div
      className="rounded-[8px] border border-[var(--color-border-emphasized)] bg-[var(--color-background-popover)] px-3 py-2 text-xs"
      style={{ boxShadow: "0 8px 20px rgba(0, 0, 0, 0.28)" }}
    >
      <div className="font-mono text-[var(--color-text-secondary)]">{label}</div>
      <div className="mt-0.5 font-mono font-medium tabular-nums text-[var(--color-text-primary)]">
        {val} {unit}
      </div>
    </div>
  );
}

export function DashboardPage() {
  const navigate = useNavigate();
  const { token } = useTheme();
  const { paletteMeta } = useAppTheme();
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [chartView, setChartView] = useState<ChartView>("services");
  const [showSamplePreview, setShowSamplePreview] = useState(true);
  const [loading, setLoading] = useState(true);
  const [exporting, setExporting] = useState<"csv" | "pdf" | null>(null);
  const [error, setError] = useState<string | null>(null);

  const accentColor = paletteMeta.swatch;
  const axisTickColor = token("--color-text-secondary");

  const loadDashboard = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.getDashboardSummary();
      setSummary(data);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load dashboard summary.");
    } finally {
      setLoading(false);
    }
  };

  const handleExport = async (scanId: string, format: "csv" | "pdf") => {
    setExporting(format);
    setError(null);
    try {
      const report = await api.createReport(scanId, format);
      await api.downloadReport(report.id, `cloudkavach-scan-${scanId.slice(0, 8)}.${format}`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : `Failed to export ${format.toUpperCase()} report.`);
    } finally {
      setExporting(null);
    }
  };

  useEffect(() => {
    void loadDashboard();
  }, []);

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

  const hasLiveScans = (summary?.total_scans ?? 0) > 0;
  const isPreviewMode = !hasLiveScans && showSamplePreview;
  const displaySummary = isPreviewMode ? SAMPLE_PREVIEW_SUMMARY : summary;

  const totalFailedInChart = (displaySummary?.severity_breakdown ?? []).reduce(
    (sum, b) => sum + b.count,
    0
  );
  const totalOutcomes = (displaySummary?.status_breakdown ?? []).reduce(
    (sum, b) => sum + b.count,
    0
  );
  const activeChartData =
    chartView === "services"
      ? displaySummary?.service_breakdown ?? []
      : displaySummary?.severity_breakdown ?? [];

  const trendData = isPreviewMode
    ? SAMPLE_TREND_DATA
    : (summary?.recent_scans ?? [])
        .filter((s) => s.status === "completed" && s.score !== null)
        .slice()
        .reverse()
        .map((s) => ({
          id: s.id.slice(0, 8),
          score: Number((s.score ?? 0).toFixed(1)),
          failed: s.failed_findings,
        }));

  const scanColumns = [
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
      key: "exit",
      header: "Exit code",
      width: pixel(76),
      align: "end" as const,
      renderCell: (scan: ScanRecord) => (
        <span className="font-mono text-xs tabular-nums text-[var(--color-text-secondary)]">
          {scan.prowler_exit_code ?? "—"}
        </span>
      ),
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
          {scan.status === "completed" && (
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
            onClick={() => navigate(`/compare?scan_id=${scan.id}`)}
          />
          <Button
            label="Findings"
            variant="secondary"
            size="sm"
            endContent={<ArrowUpRight size={13} strokeWidth={1.5} aria-hidden="true" />}
            onClick={() => navigate(`/findings?scan_id=${scan.id}`)}
          />
        </div>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <Heading level={1} weight="medium">
            Posture overview
          </Heading>
          <Text size="sm" color="secondary">
            Weighted telemetry from your latest completed Prowler JSON-OCSF scan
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
            <Button
              label={showSamplePreview ? "Show live empty state" : "Show sample preview"}
              variant="secondary"
              size="sm"
              onClick={() => setShowSamplePreview((prev) => !prev)}
            />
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
            label="Accounts & scans"
            variant="primary"
            size="sm"
            icon={<Cloud size={15} strokeWidth={1.5} aria-hidden="true" />}
            onClick={() => navigate("/accounts")}
          />
        </div>
      </div>

      {error && <Banner status="error" title={error} />}

      {isPreviewMode && (
        <Banner
          status="info"
          title="Sample Prowler OCSF preview — not live AWS data"
          description="Connect a read-only AWS account and run a worker scan to replace this preview with live posture metrics."
        />
      )}

      {/* Hero Posture Instrument + Stat Trio */}
      <motion.section
        initial={{ opacity: 0, y: 8 }}
        animate={{ opacity: 1, y: 0 }}
        transition={ckStagger(0)}
        className="ck-panel ck-instrument rounded-[16px] p-6 flex flex-col xl:flex-row xl:items-center xl:justify-between gap-6"
      >
        <div className="flex flex-col sm:flex-row sm:items-center gap-6 min-w-0 flex-1">
          <ScoreRing score={displaySummary?.security_score ?? null} size={160} />

          <div className="min-w-0 flex-1 space-y-3">
            <div className="flex flex-wrap items-center gap-2.5">
              <span className="font-mono text-xs text-[var(--color-text-secondary)]">
                {isPreviewMode ? "Sample Prowler OCSF model" : "CloudKavach weighted model"}
              </span>
              {displaySummary?.latest_scan && (
                <ScanStatusBadge value={displaySummary.latest_scan.status} />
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

        {/* Stat Cards */}
        <div className="grid grid-cols-3 gap-3 xl:w-[380px] shrink-0">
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
                size={16}
                strokeWidth={1.5}
                className="text-[var(--color-text-error)]"
                aria-hidden="true"
              />
            </div>
            <div className="mt-2.5 text-[28px] leading-none font-medium tracking-tight text-[var(--color-text-primary)]">
              <AnimatedNumber value={displaySummary?.failed_findings ?? 0} />
            </div>
            <div className="mt-2 flex items-center justify-between text-xs tabular-nums text-[var(--color-text-secondary)]">
              <span>of {displaySummary?.total_findings ?? 0}</span>
              <ArrowUpRight
                size={14}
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
              <Cloud
                size={16}
                strokeWidth={1.5}
                className="text-[var(--color-icon-secondary)]"
                aria-hidden="true"
              />
            </div>
            <div className="mt-2.5 text-[28px] leading-none font-medium tracking-tight text-[var(--color-text-primary)]">
              <AnimatedNumber value={displaySummary?.total_accounts ?? 0} />
            </div>
            <div className="mt-2 flex items-center justify-between text-xs text-[var(--color-text-secondary)]">
              <span>Read-only</span>
              <ArrowUpRight
                size={14}
                strokeWidth={1.5}
                className="text-[var(--color-icon-secondary)] group-hover:text-[var(--color-text-primary)] transition-colors"
                aria-hidden="true"
              />
            </div>
          </motion.button>

          <div className="ck-panel rounded-[12px] p-4">
            <div className="flex items-center justify-between text-xs text-[var(--color-text-secondary)]">
              <span>Scans</span>
              <Activity
                size={16}
                strokeWidth={1.5}
                className="text-[var(--color-icon-secondary)]"
                aria-hidden="true"
              />
            </div>
            <div className="mt-2.5 text-[28px] leading-none font-medium tracking-tight text-[var(--color-text-primary)]">
              <AnimatedNumber value={displaySummary?.total_scans ?? 0} />
            </div>
            <div className="mt-2 text-xs text-[var(--color-text-secondary)] truncate capitalize">
              {isPreviewMode
                ? "Sample"
                : displaySummary?.latest_scan
                ? displaySummary.latest_scan.status
                : "None"}
            </div>
          </div>
        </div>
      </motion.section>

      {/* Primary Telemetry Row: 2/3 Main Chart + 1/3 Ranked Outcomes Breakdown */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <motion.section
          initial={{ opacity: 0, y: 8 }}
          animate={{ opacity: 1, y: 0 }}
          transition={ckStagger(1)}
          className="lg:col-span-2 ck-panel rounded-[14px] p-5"
        >
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 mb-4">
            <div>
              <Heading level={2} weight="medium">
                {chartView === "services"
                  ? "Affected AWS services"
                  : chartView === "severity"
                  ? "Failures by severity"
                  : "Posture score trend"}
              </Heading>
              <Text size="xsm" color="secondary">
                {chartView === "trend"
                  ? "Completed audit score trajectory across recent scans"
                  : isPreviewMode
                  ? "Sample Prowler failure distribution across AWS services"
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
                      <AreaChart data={trendData} margin={{ top: 10, right: 12, left: -16, bottom: 0 }}>
                        <defs>
                          <linearGradient id="ckTrendArea" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="0%" stopColor={accentColor} stopOpacity={0.22} />
                            <stop offset="100%" stopColor={accentColor} stopOpacity={0.01} />
                          </linearGradient>
                        </defs>
                        <CartesianGrid
                          strokeDasharray="3 3"
                          vertical={false}
                          stroke="var(--color-border)"
                        />
                        <XAxis
                          dataKey="id"
                          stroke={axisTickColor}
                          tick={{ fill: axisTickColor, fontSize: 12, fontFamily: "IBM Plex Mono" }}
                          axisLine={false}
                          tickLine={false}
                        />
                        <YAxis
                          domain={[0, 100]}
                          stroke={axisTickColor}
                          tick={{ fill: axisTickColor, fontSize: 12, fontFamily: "IBM Plex Mono" }}
                          axisLine={false}
                          tickLine={false}
                        />
                        <Tooltip content={<ChartTooltip unit="%" />} />
                        <Area
                          type="monotone"
                          dataKey="score"
                          stroke={accentColor}
                          strokeWidth={2}
                          fill="url(#ckTrendArea)"
                          animationDuration={550}
                        />
                      </AreaChart>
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
                    <BarChart
                      data={activeChartData}
                      margin={{ top: 8, right: 8, left: -16, bottom: 0 }}
                    >
                      <CartesianGrid
                        strokeDasharray="3 3"
                        vertical={false}
                        stroke="var(--color-border)"
                      />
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
                          const param = chartView === "services" ? "service" : "severity";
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
                  Run a scan to inspect service and severity telemetry.
                </div>
              )}
            </motion.div>
          </AnimatePresence>
        </motion.section>

        {/* Ranked Check Outcomes List */}
        <motion.section
          initial={{ opacity: 0, y: 8 }}
          animate={{ opacity: 1, y: 0 }}
          transition={ckStagger(2)}
          className="ck-panel rounded-[14px] p-5 flex flex-col justify-between gap-4"
        >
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
        </motion.section>
      </div>

      {/* Recent Scans Table */}
      <motion.section
        initial={{ opacity: 0, y: 8 }}
        animate={{ opacity: 1, y: 0 }}
        transition={ckStagger(3)}
        className="ck-panel rounded-[14px] overflow-hidden"
      >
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
          data={summary?.recent_scans ?? []}
          columns={scanColumns}
          idKey="id"
          density="balanced"
          hasHover
          emptyState={
            <div className="py-8 flex flex-col items-center justify-center gap-3 text-center">
              <Text size="sm" color="secondary">
                No scans recorded in your workspace yet.
              </Text>
              <Button
                label="Configure AWS account"
                variant="secondary"
                size="sm"
                icon={<Cloud size={14} strokeWidth={1.5} aria-hidden="true" />}
                onClick={() => navigate("/accounts")}
              />
            </div>
          }
        />
      </motion.section>
    </div>
  );
}
