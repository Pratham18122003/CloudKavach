import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Coins,
  Cpu,
  HardDrive,
  RefreshCw,
  RotateCcw,
  Tag,
} from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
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
import { Divider } from "@astryxdesign/core/Divider";
import { Drawer } from "@astryxdesign/core/Drawer";
import { Heading } from "@astryxdesign/core/Heading";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Selector } from "@astryxdesign/core/Selector";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Table, pixel, proportional } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useTheme } from "@astryxdesign/core/theme";
import { api, ApiError } from "../api/client";
import { AnimatedNumber } from "../components/AnimatedNumber";
import { SeverityBadge } from "../components/Badges";
import { useAppTheme } from "../context/ThemeContext";
import type { AWSAccount, FinOpsFinding, FinOpsScanResult } from "../types/api";

const CATEGORY_LABELS: Record<string, string> = {
  idle_ec2: "Idle EC2",
  unattached_ebs: "Unattached EBS",
  stale_snapshot: "Stale Snapshots",
  gp2_to_gp3: "gp2 → gp3",
  missing_tags: "Missing Tags",
};

const CATEGORY_COLORS: Record<string, string> = {
  idle_ec2: "#f59e0b",
  unattached_ebs: "#e5484d",
  stale_snapshot: "#38bdf8",
  gp2_to_gp3: "#10b981",
  missing_tags: "#85858b",
};

function FinOpsTooltip({
  active,
  payload,
  label,
  mode,
}: {
  active?: boolean;
  payload?: Array<{
    value?: number;
    payload?: { count?: number; pct?: number; annual?: number };
  }>;
  label?: string;
  mode: "savings" | "resources";
}) {
  if (!active || !payload || payload.length === 0) return null;
  const first = payload[0];
  const val = Number(first?.value ?? 0);
  const extra = first?.payload;
  return (
    <div
      className="rounded-[8px] border border-[var(--color-border-emphasized)] bg-[var(--color-background-popover)] px-3 py-2 text-xs space-y-0.5"
      style={{ boxShadow: "0 8px 20px rgba(0, 0, 0, 0.28)" }}
    >
      {label && <div className="font-mono text-[var(--color-text-secondary)]">{label}</div>}
      {mode === "savings" ? (
        <>
          <div className="font-mono font-medium tabular-nums text-[var(--color-text-primary)]">
            ~${val.toFixed(2)}/mo · {extra?.count ?? 0} findings
          </div>
          <div className="font-mono text-[11px] text-[var(--color-text-secondary)] tabular-nums">
            ~${(val * 12).toFixed(2)}/yr heuristic
          </div>
        </>
      ) : (
        <div className="font-mono font-medium tabular-nums text-[var(--color-text-primary)]">
          {val} resources ({extra?.pct ?? 0}%)
        </div>
      )}
    </div>
  );
}

export function FinOpsPage() {
  const { token } = useTheme();
  const { paletteMeta } = useAppTheme();
  const accentColor = paletteMeta.swatch;
  const axisTickColor = token("--color-text-secondary");

  const [mode, setMode] = useState<"mock" | "aws">("mock");
  const [accounts, setAccounts] = useState<AWSAccount[]>([]);
  const [selectedAccountId, setSelectedAccountId] = useState("");
  const [regionsInput, setRegionsInput] = useState("us-east-1, us-west-2, ap-south-1");
  const [staleDays, setStaleDays] = useState("90");
  const [idleCpu, setIdleCpu] = useState("5.0");

  const [result, setResult] = useState<FinOpsScanResult | null>(null);
  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [categoryFilter, setCategoryFilter] = useState("");
  const [regionFilter, setRegionFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [selectedFinding, setSelectedFinding] = useState<FinOpsFinding | null>(null);

  const parseRegions = useCallback(
    () =>
      regionsInput
        .split(",")
        .map((r) => r.trim())
        .filter(Boolean),
    [regionsInput]
  );

  const loadInitial = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [acctList, sample] = await Promise.all([
        api.listAccounts().catch(() => []),
        api.getSampleFinops({ regions: ["us-east-1", "us-west-2", "ap-south-1"] }),
      ]);
      setAccounts(acctList);
      if (acctList.length > 0) {
        setSelectedAccountId(acctList[0].id);
      }
      setResult(sample);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load FinOps data.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadInitial();
  }, [loadInitial]);

  const handleRunAudit = async () => {
    setRunning(true);
    setError(null);
    try {
      const regions = parseRegions();
      const parsedDays = Math.max(1, Math.min(3650, Number(staleDays) || 90));
      const parsedCpu = Math.max(0.1, Math.min(100, Number(idleCpu) || 5.0));

      const next = await api.runFinopsScan({
        mode,
        aws_account_id: mode === "aws" ? selectedAccountId || undefined : undefined,
        regions: regions.length > 0 ? regions : ["us-east-1"],
        snapshot_stale_days: parsedDays,
        ec2_idle_cpu_threshold: parsedCpu,
      });
      setResult(next);
      setCategoryFilter("");
      setRegionFilter("");
      setSeverityFilter("");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "FinOps scan failed.");
    } finally {
      setRunning(false);
    }
  };

  const categoryChartData = useMemo(() => {
    const savingsMap = result?.summary.savings_by_category ?? {};
    const countMap = result?.summary.by_category ?? {};
    return Object.keys(savingsMap)
      .map((key) => ({
        key,
        name: CATEGORY_LABELS[key] ?? key,
        savings: Number((savingsMap[key] ?? 0).toFixed(2)),
        count: countMap[key] ?? 0,
      }))
      .filter((row) => row.savings > 0)
      .sort((a, b) => b.savings - a.savings || b.count - a.count);
  }, [result]);

  const missingTagAlerts = result?.summary.by_category?.missing_tags ?? 0;

  const regionChartData = useMemo(() => {
    const savingsMap = result?.summary.savings_by_region ?? {};
    const countMap = result?.summary.by_region ?? {};
    const keys = Array.from(new Set([...Object.keys(savingsMap), ...Object.keys(countMap)]));
    return keys
      .map((reg) => ({
        name: reg,
        savings: Number((savingsMap[reg] ?? 0).toFixed(2)),
        count: countMap[reg] ?? 0,
      }))
      .sort((a, b) => b.savings - a.savings || b.count - a.count);
  }, [result]);

  const tagComplianceDonut = useMemo(() => {
    const total = result?.summary.resources_scanned?.total ?? 0;
    const pct = result?.summary.tag_compliance_percent ?? 100;
    const tagged =
      result?.summary.tagged_resources_count ??
      (total > 0 ? Math.round((pct / 100) * total) : 0);
    const untagged =
      result?.summary.untagged_resources_count ?? Math.max(0, total - tagged);
    const compliantPct = total > 0 ? Number(((tagged / total) * 100).toFixed(1)) : 100;
    const nonCompliantPct = Number(Math.max(0, 100 - compliantPct).toFixed(1));
    return [
      { name: "Compliant", value: tagged, pct: compliantPct, fill: "#10b981" },
      { name: "Missing required tags", value: untagged, pct: nonCompliantPct, fill: "#f59e0b" },
    ];
  }, [result]);

  const filteredFindings = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return (result?.findings ?? [])
      .filter((item) => {
        if (categoryFilter && item.category !== categoryFilter) return false;
        if (regionFilter && item.region !== regionFilter) return false;
        if (severityFilter && item.severity !== severityFilter) return false;
        if (q) {
          const hay = `${item.resource_id} ${item.title} ${item.check_id} ${JSON.stringify(item.tags ?? {})}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      })
      .map((item) => ({
        ...item,
        row_id: `${item.check_id}::${item.region}::${item.resource_id}`,
      }));
  }, [result, categoryFilter, regionFilter, severityFilter, searchQuery]);

  const tableColumns = useMemo(
    () => [
      {
        key: "severity",
        header: "Severity",
        width: pixel(104),
        renderCell: (item: FinOpsFinding) => <SeverityBadge value={item.severity} />,
      },
      {
        key: "category",
        header: "Category",
        width: pixel(136),
        renderCell: (item: FinOpsFinding) => (
          <Badge variant="neutral" label={CATEGORY_LABELS[item.category] ?? item.category} />
        ),
      },
      {
        key: "resource",
        header: "Resource & metadata",
        width: proportional(3, { minWidth: 260 }),
        renderCell: (item: FinOpsFinding) => {
          const metaName =
            item.metadata && typeof item.metadata.resource_name === "string"
              ? item.metadata.resource_name
              : null;
          return (
            <div className="min-w-0 space-y-0.5">
              <button
                type="button"
                onClick={() => setSelectedFinding(item)}
                className="block text-left text-sm font-medium text-[var(--color-text-primary)] hover:text-[var(--color-text-accent)] transition-colors cursor-pointer"
              >
                {item.title}
              </button>
              <div className="font-mono text-xs text-[var(--color-text-accent)] break-all">
                {item.resource_id}
                {metaName ? ` · ${metaName}` : ""}
              </div>
              {item.tags && Object.keys(item.tags).length > 0 && (
                <div className="flex flex-wrap gap-1 pt-0.5">
                  {Object.entries(item.tags)
                    .slice(0, 4)
                    .map(([k, v]) => (
                      <span
                        key={k}
                        className="rounded border border-[var(--color-border)] bg-[var(--color-background-muted)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--color-text-secondary)]"
                      >
                        {k}:{v}
                      </span>
                    ))}
                </div>
              )}
            </div>
          );
        },
      },
      {
        key: "region",
        header: "Region",
        width: pixel(116),
        renderCell: (item: FinOpsFinding) => (
          <span className="font-mono text-xs text-[var(--color-text-secondary)]">
            {item.region}
          </span>
        ),
      },
      {
        key: "savings",
        header: "Est. savings",
        width: pixel(120),
        align: "end" as const,
        renderCell: (item: FinOpsFinding) => (
          <span className="font-mono text-xs font-medium tabular-nums text-[var(--color-text-primary)]">
            {item.estimated_monthly_savings_usd > 0
              ? `~$${item.estimated_monthly_savings_usd.toFixed(2)}/mo`
              : "Governance"}
          </span>
        ),
      },
      {
        key: "inspect",
        header: "Details",
        width: pixel(108),
        align: "end" as const,
        renderCell: (item: FinOpsFinding) => (
          <Button
            label="Inspect"
            variant="secondary"
            size="sm"
            onClick={() => setSelectedFinding(item)}
          />
        ),
      },
    ],
    []
  );

  if (loading && !result) {
    return (
      <div className="space-y-6">
        <Skeleton width={260} height={36} />
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          <Skeleton width="100%" height={110} />
          <Skeleton width="100%" height={110} />
          <Skeleton width="100%" height={110} />
          <Skeleton width="100%" height={110} />
        </div>
        <Skeleton width="100%" height={320} />
      </div>
    );
  }

  const summary = result?.summary;
  const scanned = summary?.resources_scanned;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <Heading level={1} weight="medium">
            FinOps & waste explorer
          </Heading>
          <Text size="sm" color="secondary">
            Read-only detection for unattached EBS, stale snapshots, gp2→gp3 upgrades, idle EC2, and cost-allocation tags
          </Text>
        </div>

        <div className="flex items-center gap-2">
          <Badge
            variant="neutral"
            label={result?.mode === "aws" ? "Read-only AWS mode" : "Offline mock fixture"}
          />
          {result?.scan_metadata?.duration_ms !== undefined && (
            <Badge
              variant="neutral"
              label={`${result.scan_metadata.duration_ms} ms`}
            />
          )}
        </div>
      </div>

      {error && <Banner status="error" title={error} />}

      {summary && (
        <Banner
          status="info"
          title="Heuristic savings notice"
          description={summary.estimate_disclaimer}
        />
      )}

      {result && result.warnings.length > 0 && (
        <Banner
          status="warning"
          title="Partial permission or AWS warning"
          description={result.warnings.join(" | ")}
        />
      )}

      {/* Interactive Audit Parameters Panel */}
      <section className="ck-panel rounded-[14px] p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <Heading level={2} weight="medium">
            Scan parameters & thresholds
          </Heading>
          <SegmentedControl
            label="Audit source"
            size="sm"
            value={mode}
            onChange={(next) => setMode(next as "mock" | "aws")}
          >
            <SegmentedControlItem value="mock" label="Offline mock" />
            <SegmentedControlItem value="aws" label="AWS account" />
          </SegmentedControl>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          {mode === "aws" && (
            <Selector
              label="Target AWS account"
              placeholder={accounts.length === 0 ? "No accounts configured" : "Select account"}
              isDisabled={accounts.length === 0}
              value={selectedAccountId || undefined}
              onChange={(val) => setSelectedAccountId(val ?? "")}
              options={accounts.map((a) => ({
                value: a.id,
                label: `${a.label} (${a.default_region})`,
              }))}
            />
          )}
          <TextInput
            label="Regions (comma-separated)"
            value={regionsInput}
            onChange={setRegionsInput}
            placeholder="us-east-1, us-west-2, ap-south-1"
          />
          <TextInput
            label="Snapshot stale threshold (days)"
            value={staleDays}
            onChange={setStaleDays}
            placeholder="90"
          />
          <TextInput
            label="Idle EC2 CPU threshold (%)"
            value={idleCpu}
            onChange={setIdleCpu}
            placeholder="5.0"
          />
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
          <div className="font-mono text-xs text-[var(--color-text-secondary)]">
            Required cost tags:{" "}
            {(result?.scan_metadata?.thresholds?.required_tags ?? ["Owner", "Env", "Service"]).join(", ")}
          </div>
          <Button
            label={running ? "Scanning..." : "Run FinOps audit"}
            variant="primary"
            size="sm"
            isLoading={running}
            isDisabled={mode === "aws" && !selectedAccountId}
            icon={<RefreshCw size={14} strokeWidth={1.6} aria-hidden="true" />}
            onClick={() => void handleRunAudit()}
          />
        </div>
      </section>

      {/* KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="ck-panel rounded-[14px] p-5">
          <div className="flex items-center justify-between text-xs text-[var(--color-text-secondary)]">
            <span>Est. monthly savings</span>
            <Coins size={16} strokeWidth={1.5} className="text-[#10b981]" aria-hidden="true" />
          </div>
          <div className="mt-2.5 text-[28px] leading-none font-medium tabular-nums text-[var(--color-text-primary)]">
            ~$<AnimatedNumber value={Math.round(summary?.estimated_monthly_savings_usd ?? 0)} />
          </div>
          <div className="mt-2 text-xs text-[var(--color-text-secondary)] tabular-nums">
            Exact heuristic: ${(summary?.estimated_monthly_savings_usd ?? 0).toFixed(2)}/mo
          </div>
        </div>

        <div className="ck-panel rounded-[14px] p-5">
          <div className="flex items-center justify-between text-xs text-[var(--color-text-secondary)]">
            <span>Est. annual savings</span>
            <HardDrive size={16} strokeWidth={1.5} className="text-[var(--color-icon-accent)]" aria-hidden="true" />
          </div>
          <div className="mt-2.5 text-[28px] leading-none font-medium tabular-nums text-[var(--color-text-primary)]">
            ~$<AnimatedNumber value={Math.round(summary?.estimated_annual_savings_usd ?? 0)} />
          </div>
          <div className="mt-2 text-xs text-[var(--color-text-secondary)] tabular-nums">
            Across {result?.regions_scanned.length ?? 0} region(s)
          </div>
        </div>

        <div className="ck-panel rounded-[14px] p-5">
          <div className="flex items-center justify-between text-xs text-[var(--color-text-secondary)]">
            <span>Tag compliance</span>
            <Tag size={16} strokeWidth={1.5} className="text-[#f59e0b]" aria-hidden="true" />
          </div>
          <div className="mt-2.5 text-[28px] leading-none font-medium tabular-nums text-[var(--color-text-primary)]">
            {(summary?.tag_compliance_percent ?? 100).toFixed(1)}%
          </div>
          <div className="mt-2 text-xs text-[var(--color-text-secondary)] tabular-nums">
            {summary?.by_category?.missing_tags ?? 0} untagged resource alerts
          </div>
        </div>

        <div className="ck-panel rounded-[14px] p-5">
          <div className="flex items-center justify-between text-xs text-[var(--color-text-secondary)]">
            <span>Inventory scanned</span>
            <Cpu size={16} strokeWidth={1.5} className="text-[var(--color-icon-secondary)]" aria-hidden="true" />
          </div>
          <div className="mt-2.5 text-[28px] leading-none font-medium tabular-nums text-[var(--color-text-primary)]">
            <AnimatedNumber value={scanned?.total ?? 0} />
          </div>
          <div className="mt-2 font-mono text-[11px] text-[var(--color-text-secondary)] tabular-nums">
            {scanned?.volumes ?? 0} vol · {scanned?.snapshots ?? 0} snap · {scanned?.instances ?? 0} ec2
          </div>
        </div>
      </div>

      {/* 3-Chart FinOps Analytics Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <section className="ck-panel rounded-[14px] p-5 space-y-3">
          <div>
            <Heading level={2} weight="medium">
              Savings by category
            </Heading>
            <Text size="xsm" color="secondary">
              Click a bar to filter table below
            </Text>
          </div>
          <div className="h-56 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={categoryChartData}
                layout="vertical"
                margin={{ top: 4, right: 12, left: 6, bottom: 0 }}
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
                <Tooltip cursor={{ fill: "var(--color-overlay-hover)" }} content={<FinOpsTooltip mode="savings" />} />
                <Bar
                  dataKey="savings"
                  radius={[0, 6, 6, 0]}
                  maxBarSize={24}
                  className="cursor-pointer"
                  onClick={(entry) => {
                    if (entry?.key) {
                      setCategoryFilter((prev) =>
                        prev === String(entry.key) ? "" : String(entry.key)
                      );
                    }
                  }}
                >
                  {categoryChartData.map((entry) => (
                    <Cell
                      key={entry.key}
                      fill={CATEGORY_COLORS[entry.key] ?? accentColor}
                      fillOpacity={categoryFilter && categoryFilter !== entry.key ? 0.35 : 1}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
          {missingTagAlerts > 0 && (
            <button
              type="button"
              onClick={() =>
                setCategoryFilter((prev) => (prev === "missing_tags" ? "" : "missing_tags"))
              }
              className="w-full flex items-center justify-between rounded-[8px] border border-[var(--color-border)] bg-[var(--color-background-muted)] px-3 py-1.5 text-xs hover:border-[var(--color-border-emphasized)] transition-colors cursor-pointer"
            >
              <span className="text-[var(--color-text-secondary)]">
                Tag governance ($0 direct spend)
              </span>
              <span className="font-mono text-[var(--color-text-primary)]">
                {missingTagAlerts} alerts {categoryFilter === "missing_tags" ? "(active)" : "→"}
              </span>
            </button>
          )}
        </section>

        <section className="ck-panel rounded-[14px] p-5 space-y-3">
          <div>
            <Heading level={2} weight="medium">
              Regional cost waste
            </Heading>
            <Text size="xsm" color="secondary">
              Estimated monthly savings across AWS regions
            </Text>
          </div>
          <div className="h-56 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={regionChartData} margin={{ top: 8, right: 8, left: -14, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="var(--color-border)" />
                <XAxis
                  dataKey="name"
                  stroke={axisTickColor}
                  tick={{ fill: axisTickColor, fontSize: 11, fontFamily: "IBM Plex Mono" }}
                  axisLine={false}
                  tickLine={false}
                />
                <YAxis
                  stroke={axisTickColor}
                  tick={{ fill: axisTickColor, fontSize: 11, fontFamily: "IBM Plex Mono" }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip cursor={{ fill: "var(--color-overlay-hover)" }} content={<FinOpsTooltip mode="savings" />} />
                <Bar
                  dataKey="savings"
                  radius={[6, 6, 0, 0]}
                  maxBarSize={48}
                  className="cursor-pointer"
                  onClick={(entry) => {
                    if (entry?.name) {
                      setRegionFilter((prev) =>
                        prev === String(entry.name) ? "" : String(entry.name)
                      );
                    }
                  }}
                >
                  {regionChartData.map((entry) => (
                    <Cell
                      key={entry.name}
                      fill={accentColor}
                      fillOpacity={regionFilter && regionFilter !== entry.name ? 0.35 : 1}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </section>

        <section className="ck-panel rounded-[14px] p-5 flex flex-col justify-between gap-3">
          <div>
            <Heading level={2} weight="medium">
              Tag governance split
            </Heading>
            <Text size="xsm" color="secondary">
              Required allocation tag coverage across {scanned?.total ?? 0} scanned resources
            </Text>
          </div>
          {(scanned?.total ?? 0) > 0 ? (
            <div className="flex items-center gap-4">
              <div className="h-44 w-44 shrink-0">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={tagComplianceDonut}
                      dataKey="value"
                      nameKey="name"
                      innerRadius={42}
                      outerRadius={68}
                      paddingAngle={3}
                    >
                      {tagComplianceDonut.map((entry) => (
                        <Cell key={entry.name} fill={entry.fill} />
                      ))}
                    </Pie>
                    <Tooltip content={<FinOpsTooltip mode="resources" />} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <div className="space-y-2.5 text-xs flex-1">
                {tagComplianceDonut.map((item) => (
                  <div key={item.name} className="space-y-0.5">
                    <div className="flex items-center justify-between">
                      <span className="inline-flex items-center gap-1.5 text-[var(--color-text-secondary)]">
                        <span
                          className="h-2 w-2 rounded-full"
                          style={{ backgroundColor: item.fill }}
                          aria-hidden="true"
                        />
                        {item.name}
                      </span>
                    </div>
                    <div className="font-mono font-medium tabular-nums text-[var(--color-text-primary)]">
                      {item.value} resources ({item.pct}%)
                    </div>
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <div className="h-44 flex items-center justify-center text-xs text-[var(--color-text-secondary)]">
              No EC2, EBS, or Snapshot resources found in selected regions.
            </div>
          )}
        </section>
      </div>

      {/* Findings Table Filters */}
      <section className="ck-panel rounded-[14px] p-4 grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-3 items-end">
        <TextInput
          label="Search resource or tag"
          placeholder="vol-..., m5.large, Owner..."
          value={searchQuery}
          onChange={setSearchQuery}
        />
        <Selector
          label="Category"
          value={categoryFilter || "ALL"}
          onChange={(val) => setCategoryFilter(!val || val === "ALL" ? "" : val)}
          options={[
            { value: "ALL", label: "All categories" },
            ...Object.entries(CATEGORY_LABELS).map(([k, v]) => ({ value: k, label: v })),
          ]}
        />
        <Selector
          label="Region"
          value={regionFilter || "ALL"}
          onChange={(val) => setRegionFilter(!val || val === "ALL" ? "" : val)}
          options={[
            { value: "ALL", label: "All regions" },
            ...(result?.regions_scanned ?? []).map((r) => ({ value: r, label: r })),
          ]}
        />
        <Selector
          label="Severity"
          value={severityFilter || "ALL"}
          onChange={(val) => setSeverityFilter(!val || val === "ALL" ? "" : val)}
          options={[
            { value: "ALL", label: "All severities" },
            { value: "High", label: "High" },
            { value: "Medium", label: "Medium" },
            { value: "Low", label: "Low" },
          ]}
        />
        <Button
          label="Reset filters"
          variant="secondary"
          icon={<RotateCcw size={14} strokeWidth={1.5} aria-hidden="true" />}
          onClick={() => {
            setCategoryFilter("");
            setRegionFilter("");
            setSeverityFilter("");
            setSearchQuery("");
          }}
        />
      </section>

      {/* FinOps Findings Table */}
      <section className="ck-panel rounded-[14px] overflow-hidden">
        <div className="px-5 py-3.5 border-b border-[var(--color-border)] flex items-center justify-between">
          <Heading level={2} weight="medium">
            Detected cost waste & tagging gaps ({filteredFindings.length})
          </Heading>
          <span className="font-mono text-xs text-[var(--color-text-secondary)]">
            Account {result?.account_id ?? "—"}
          </span>
        </div>

        <Table
          data={filteredFindings}
          columns={tableColumns}
          idKey="row_id"
          density="balanced"
          hasHover
          emptyState={
            <div className="py-10 text-center text-sm text-[var(--color-text-secondary)]">
              No FinOps findings match the active filters.
            </div>
          }
        />
      </section>

      {/* Resource Metadata & Savings Drawer */}
      <Drawer
        isOpen={Boolean(selectedFinding)}
        onOpenChange={(isOpen) => {
          if (!isOpen) setSelectedFinding(null);
        }}
        label={selectedFinding?.title ?? "FinOps resource metadata"}
        side="end"
        width={520}
        padding={6}
      >
        {selectedFinding && (
          <div className="space-y-5 text-sm">
            <div className="space-y-1.5">
              <Heading level={2} weight="medium">
                {selectedFinding.title}
              </Heading>
              <div className="font-mono text-xs text-[var(--color-text-secondary)]">
                {selectedFinding.service.toUpperCase()} · {selectedFinding.region} ·{" "}
                {selectedFinding.resource_id}
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge value={selectedFinding.severity} />
              <Badge
                variant="neutral"
                label={CATEGORY_LABELS[selectedFinding.category] ?? selectedFinding.category}
              />
              <span className="font-mono text-xs text-[var(--color-text-accent)]">
                {selectedFinding.check_id}
              </span>
            </div>

            <div className="rounded-[10px] border border-[var(--color-border)] bg-[var(--color-background-muted)] p-4 space-y-2">
              <div className="text-xs text-[var(--color-text-secondary)]">Heuristic savings</div>
              <div className="font-mono text-lg font-medium tabular-nums text-[var(--color-text-primary)]">
                {selectedFinding.estimated_monthly_savings_usd > 0
                  ? `~$${selectedFinding.estimated_monthly_savings_usd.toFixed(2)}/mo (~$${(selectedFinding.estimated_monthly_savings_usd * 12).toFixed(2)}/yr)`
                  : "$0.00/mo (Tag governance finding)"}
              </div>
              <div className="text-xs text-[var(--color-text-secondary)]">{selectedFinding.detail}</div>
            </div>

            <Divider />

            <div className="space-y-2">
              <Text size="xsm" color="secondary" weight="medium">
                Recommended remediation
              </Text>
              <div className="text-sm text-[var(--color-text-primary)]">
                {selectedFinding.remediation}
              </div>
            </div>

            {selectedFinding.metadata && Object.keys(selectedFinding.metadata).length > 0 && (
              <div className="space-y-2">
                <Text size="xsm" color="secondary" weight="medium">
                  Resource telemetry metadata
                </Text>
                <div className="grid grid-cols-2 gap-2 text-xs">
                  {Object.entries(selectedFinding.metadata).map(([k, v]) => (
                    <div
                      key={k}
                      className="rounded-[8px] border border-[var(--color-border)] bg-[var(--color-background-muted)] p-2.5"
                    >
                      <div className="font-mono text-[11px] text-[var(--color-text-secondary)]">
                        {k}
                      </div>
                      <div className="mt-0.5 font-mono text-[var(--color-text-primary)] break-all">
                        {Array.isArray(v) ? v.join(", ") : String(v ?? "—")}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {selectedFinding.tags && Object.keys(selectedFinding.tags).length > 0 && (
              <div className="space-y-2">
                <Text size="xsm" color="secondary" weight="medium">
                  Resource tags
                </Text>
                <div className="flex flex-wrap gap-1.5">
                  {Object.entries(selectedFinding.tags).map(([k, v]) => (
                    <span
                      key={k}
                      className="rounded border border-[var(--color-border)] bg-[var(--color-background-muted)] px-2 py-1 font-mono text-xs text-[var(--color-text-primary)]"
                    >
                      {k}={v}
                    </span>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </Drawer>
    </div>
  );
}
