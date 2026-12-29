import { useEffect, useMemo, useState } from "react";
import { CheckCircle2, Flame, ShieldCheck, TrendingDown, TrendingUp } from "lucide-react";
import { AnimatePresence, motion } from "framer-motion";
import { useSearchParams } from "react-router-dom";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Heading } from "@astryxdesign/core/Heading";
import { Selector } from "@astryxdesign/core/Selector";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Table, pixel, proportional } from "@astryxdesign/core/Table";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useTheme } from "@astryxdesign/core/theme";
import { api, ApiError } from "../api/client";
import { AnimatedNumber } from "../components/AnimatedNumber";
import { ScanStatusBadge, SeverityBadge, WorkflowStatusBadge } from "../components/Badges";
import { CK_EASE } from "../lib/motion";
import type { ComparisonFindingItem, ScanComparisonResponse, ScanRecord } from "../types/api";

type BucketTab = "new" | "fixed" | "still_open";

export function ComparePage() {
  const [searchParams] = useSearchParams();
  const { token } = useTheme();
  const axisTickColor = token("--color-text-secondary");
  const initialScanId = searchParams.get("scan_id") ?? "";

  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [targetScanId, setTargetScanId] = useState(initialScanId);
  const [baselineScanId, setBaselineScanId] = useState("");
  const [comparison, setComparison] = useState<ScanComparisonResponse | null>(null);
  const [activeTab, setActiveTab] = useState<BucketTab>("new");
  const [filterText, setFilterText] = useState("");
  const [loadingScans, setLoadingScans] = useState(true);
  const [loadingCompare, setLoadingCompare] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setLoadingScans(true);
    api
      .listScans()
      .then((list) => {
        setScans(list);
        if (!initialScanId && list.length > 0) {
          const preferred = list.find((s) => s.status === "completed") ?? list[0];
          setTargetScanId(preferred.id);
        }
      })
      .catch((err) => {
        setError(err instanceof ApiError ? err.message : "Failed to load scans.");
      })
      .finally(() => setLoadingScans(false));
  }, [initialScanId]);

  useEffect(() => {
    if (!targetScanId) {
      setComparison(null);
      return;
    }
    setLoadingCompare(true);
    setError(null);
    api
      .compareScan(targetScanId, baselineScanId || undefined)
      .then((res) => {
        setComparison(res);
        if (res.counts.new > 0) setActiveTab("new");
        else if (res.counts.fixed > 0) setActiveTab("fixed");
        else setActiveTab("still_open");
      })
      .catch((err) => {
        setError(err instanceof ApiError ? err.message : "Failed to compare scans.");
        setComparison(null);
      })
      .finally(() => setLoadingCompare(false));
  }, [targetScanId, baselineScanId]);

  const targetScanObj = scans.find((s) => s.id === targetScanId);
  const candidateBaselines = scans.filter(
    (s) => s.id !== targetScanId && (!targetScanObj || s.aws_account_id === targetScanObj.aws_account_id)
  );

  const rawItems: ComparisonFindingItem[] = comparison ? comparison[activeTab] : [];
  const normalizedFilter = filterText.trim().toLowerCase();
  const activeItems = normalizedFilter
    ? rawItems.filter(
        (item) =>
          item.check_id.toLowerCase().includes(normalizedFilter) ||
          item.title.toLowerCase().includes(normalizedFilter) ||
          item.resource_id.toLowerCase().includes(normalizedFilter) ||
          item.service.toLowerCase().includes(normalizedFilter) ||
          item.severity.toLowerCase().includes(normalizedFilter)
      )
    : rawItems;

  const delta = comparison?.score_delta ?? null;

  const severityDiffChart = useMemo(() => {
    if (!comparison) return [];
    const tiers = ["Critical", "High", "Medium", "Low"];
    return tiers
      .map((sev) => ({
        name: sev,
        new: comparison.new.filter((i) => i.severity === sev).length,
        fixed: comparison.fixed.filter((i) => i.severity === sev).length,
        still_open: comparison.still_open.filter((i) => i.severity === sev).length,
      }))
      .filter((row) => row.new + row.fixed + row.still_open > 0);
  }, [comparison]);

  const diffColumns = [
    {
      key: "diff_state",
      header: "Diff",
      width: pixel(102),
      renderCell: () => {
        const badgeCfg =
          activeTab === "new"
            ? { variant: "error" as const, label: "New" }
            : activeTab === "fixed"
            ? { variant: "success" as const, label: "Fixed" }
            : { variant: "warning" as const, label: "Still open" };
        return <Badge variant={badgeCfg.variant} label={badgeCfg.label} />;
      },
    },
    {
      key: "severity",
      header: "Severity",
      width: pixel(116),
      renderCell: (item: ComparisonFindingItem) => <SeverityBadge value={item.severity} />,
    },
    {
      key: "title",
      header: "Check & resource",
      width: proportional(3, { minWidth: 260 }),
      renderCell: (item: ComparisonFindingItem) => (
        <div className="min-w-0 space-y-0.5">
          <div className="text-sm font-medium leading-snug text-[var(--color-text-primary)]">
            {item.title}
          </div>
          <div className="font-mono text-xs text-[var(--color-text-accent)] break-all">
            {item.check_id}
          </div>
          <div className="font-mono text-[11px] text-[var(--color-text-secondary)] break-all">
            {item.resource_id}
          </div>
        </div>
      ),
    },
    {
      key: "service",
      header: "Service & region",
      width: pixel(140),
      renderCell: (item: ComparisonFindingItem) => (
        <div className="whitespace-nowrap text-xs">
          <div className="font-mono font-medium uppercase text-[var(--color-text-primary)]">
            {item.service}
          </div>
          <div className="text-[var(--color-text-secondary)]">{item.region}</div>
        </div>
      ),
    },
    {
      key: "workflow",
      header: "Workflow",
      width: pixel(140),
      renderCell: (item: ComparisonFindingItem) => <WorkflowStatusBadge value={item.workflow_status} />,
    },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <Heading level={1} weight="medium">
            Scan comparison
          </Heading>
          <Text size="sm" color="secondary">
            Track new, fixed, and still-open findings across audits (failed scans never mark items fixed)
          </Text>
        </div>

        <div className="flex items-center gap-2">
          {delta !== null && (
            <Badge
              variant={delta >= 0 ? "success" : "error"}
              icon={
                delta >= 0 ? (
                  <TrendingUp size={13} strokeWidth={1.6} aria-hidden="true" />
                ) : (
                  <TrendingDown size={13} strokeWidth={1.6} aria-hidden="true" />
                )
              }
              label={`Score delta ${delta >= 0 ? "+" : ""}${delta.toFixed(1)}%`}
            />
          )}
        </div>
      </div>

      {/* Scan Selectors */}
      <div className="ck-panel rounded-[14px] p-4 grid grid-cols-1 md:grid-cols-2 gap-4">
        <Selector
          label="Target scan (newer)"
          isDisabled={loadingScans || scans.length === 0}
          placeholder="No scans available"
          value={targetScanId || undefined}
          onChange={(val) => {
            setTargetScanId(val ?? "");
            setBaselineScanId("");
          }}
          options={scans.map((s) => ({
            value: s.id,
            label: `${s.id.slice(0, 8)} · ${s.status}${
              s.score !== null ? ` · ${s.score.toFixed(1)}%` : ""
            } · ${new Date(s.created_at).toLocaleString()}`,
          }))}
        />

        <div className="space-y-1.5">
          <Selector
            label="Baseline scan (older)"
            isDisabled={loadingScans || candidateBaselines.length === 0}
            value={baselineScanId || "AUTO"}
            onChange={(val) => setBaselineScanId(!val || val === "AUTO" ? "" : val)}
            options={[
              { value: "AUTO", label: "Auto-select previous completed scan" },
              ...candidateBaselines.map((s) => ({
                value: s.id,
                label: `${s.id.slice(0, 8)} · ${s.status}${
                  s.score !== null ? ` · ${s.score.toFixed(1)}%` : ""
                } · ${new Date(s.created_at).toLocaleString()}`,
              })),
            ]}
          />
          {!baselineScanId && comparison?.baseline_scan && (
            <div className="font-mono text-xs tabular-nums text-[var(--color-text-secondary)]">
              Auto-resolved baseline: {comparison.baseline_scan.id.slice(0, 8)} ·{" "}
              {comparison.baseline_scan.status}
            </div>
          )}
        </div>
      </div>

      {error && <Banner status="error" title={error} />}

      {comparison?.warning && (
        <Banner
          status={comparison.is_partial_or_failed ? "warning" : "info"}
          title={comparison.warning}
          description={
            comparison.baseline_scan ? (
              <span className="inline-flex flex-wrap items-center gap-3 pt-1 text-xs">
                <span className="inline-flex items-center gap-1.5">
                  Target: <ScanStatusBadge value={comparison.target_scan.status} />
                </span>
                <span className="inline-flex items-center gap-1.5">
                  Baseline: <ScanStatusBadge value={comparison.baseline_scan.status} />
                </span>
              </span>
            ) : undefined
          }
        />
      )}

      {loadingCompare ? (
        <Skeleton width="100%" height={220} />
      ) : comparison ? (
        <>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            {(
              [
                {
                  key: "new",
                  label: "New failures",
                  count: comparison.counts.new,
                  icon: Flame,
                  iconCls: "text-[var(--color-text-error)]",
                  hint: "Introduced since baseline",
                },
                {
                  key: "fixed",
                  label: "Fixed",
                  count: comparison.counts.fixed,
                  icon: CheckCircle2,
                  iconCls: "text-[var(--color-text-success)]",
                  hint: comparison.is_partial_or_failed
                    ? "Blocked on failed or partial scan"
                    : "Passed in target scan",
                },
                {
                  key: "still_open",
                  label: "Still open",
                  count: comparison.counts.still_open,
                  icon: ShieldCheck,
                  iconCls: "text-[var(--color-text-warning)]",
                  hint: "Unresolved since baseline",
                },
              ] as const
            ).map((card) => {
              const Icon = card.icon;
              const active = activeTab === card.key;
              return (
                <motion.button
                  key={card.key}
                  type="button"
                  whileTap={{ scale: 0.985 }}
                  transition={{ duration: 0.14, ease: CK_EASE }}
                  onClick={() => setActiveTab(card.key)}
                  className={`relative ck-panel ck-panel-interactive rounded-[14px] p-5 text-left cursor-pointer ${
                    active ? "border-[var(--color-border-emphasized)] bg-[var(--color-background-surface)]" : ""
                  }`}
                >
                  {active && (
                    <motion.span
                      layoutId="compare-bucket-indicator"
                      transition={{ duration: 0.22, ease: CK_EASE }}
                      className="absolute inset-x-4 top-0 h-[2px] rounded-full bg-[var(--color-accent)]"
                      aria-hidden="true"
                    />
                  )}
                  <div className="flex items-center justify-between text-xs text-[var(--color-text-secondary)]">
                    <span>{card.label}</span>
                    <Icon size={16} strokeWidth={1.5} className={card.iconCls} aria-hidden="true" />
                  </div>
                  <div className="mt-2.5 text-[28px] leading-none font-medium tracking-tight text-[var(--color-text-primary)]">
                    <AnimatedNumber value={card.count} />
                  </div>
                  <div className="mt-2 text-xs text-[var(--color-text-secondary)]">{card.hint}</div>
                </motion.button>
              );
            })}
          </div>

          <div className="ck-panel rounded-[14px] overflow-hidden">
            {severityDiffChart.length > 0 && (
              <div className="px-5 pt-4 pb-2 border-b border-[var(--color-border)] space-y-2">
                <div className="flex items-center justify-between text-xs text-[var(--color-text-secondary)]">
                  <span>Drift by severity tier</span>
                  <span className="font-mono">New (red) · Fixed (green) · Still open (amber)</span>
                </div>
                <div className="h-44 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={severityDiffChart} margin={{ top: 6, right: 8, left: -18, bottom: 0 }}>
                      <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="var(--color-border)" />
                      <XAxis
                        dataKey="name"
                        stroke={axisTickColor}
                        tick={{ fill: axisTickColor, fontSize: 11, fontFamily: "IBM Plex Mono" }}
                        axisLine={false}
                        tickLine={false}
                      />
                      <YAxis
                        allowDecimals={false}
                        stroke={axisTickColor}
                        tick={{ fill: axisTickColor, fontSize: 11, fontFamily: "IBM Plex Mono" }}
                        axisLine={false}
                        tickLine={false}
                      />
                      <Tooltip
                        cursor={{ fill: "var(--color-overlay-hover)" }}
                        contentStyle={{
                          backgroundColor: "var(--color-background-popover)",
                          borderColor: "var(--color-border-emphasized)",
                          borderRadius: "8px",
                          fontSize: "12px",
                        }}
                      />
                      <Bar dataKey="new" name="New" stackId="drift" fill="#e5484d" radius={[0, 0, 0, 0]} maxBarSize={38} />
                      <Bar dataKey="still_open" name="Still open" stackId="drift" fill="#d97706" radius={[0, 0, 0, 0]} maxBarSize={38} />
                      <Bar dataKey="fixed" name="Fixed" stackId="drift" fill="#10b981" radius={[4, 4, 0, 0]} maxBarSize={38} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>
            )}

            {/* Proportional Drift Summary Bar */}
            {comparison.counts.new + comparison.counts.fixed + comparison.counts.still_open > 0 && (
              <div className="px-5 pt-4 pb-1 space-y-1.5">
                <div className="flex items-center justify-between text-xs text-[var(--color-text-secondary)]">
                  <span>Drift distribution</span>
                  <span className="font-mono tabular-nums">
                    {comparison.counts.new} new · {comparison.counts.fixed} fixed ·{" "}
                    {comparison.counts.still_open} open
                  </span>
                </div>
                <div className="ck-well h-2 w-full rounded-full overflow-hidden flex">
                  {[
                    { key: "new", count: comparison.counts.new, color: "#e5484d" },
                    { key: "fixed", count: comparison.counts.fixed, color: "#10b981" },
                    { key: "still_open", count: comparison.counts.still_open, color: "#d97706" },
                  ].map((seg) => {
                    const totalDiff =
                      comparison.counts.new +
                      comparison.counts.fixed +
                      comparison.counts.still_open;
                    if (seg.count === 0 || totalDiff === 0) return null;
                    return (
                      <motion.div
                        key={seg.key}
                        initial={{ width: 0 }}
                        animate={{ width: `${(seg.count / totalDiff) * 100}%` }}
                        transition={{ duration: 0.5, ease: CK_EASE }}
                        style={{ backgroundColor: seg.color }}
                      />
                    );
                  })}
                </div>
              </div>
            )}

            <div className="px-5 pt-3 border-b border-[var(--color-border)] flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
              <TabList
                value={activeTab}
                edge="bleed"
                onChange={(next) => setActiveTab(next as BucketTab)}
              >
                <Tab value="new" label={`New (${comparison.counts.new})`} />
                <Tab value="fixed" label={`Fixed (${comparison.counts.fixed})`} />
                <Tab value="still_open" label={`Still open (${comparison.counts.still_open})`} />
              </TabList>

              <div className="pb-3 sm:pb-2 flex items-center gap-3">
                {comparison.baseline_scan && (
                  <span className="hidden lg:inline font-mono text-xs tabular-nums text-[var(--color-text-secondary)]">
                    {comparison.baseline_scan.id.slice(0, 8)} → {comparison.target_scan.id.slice(0, 8)}
                  </span>
                )}
                <div className="w-full sm:w-64">
                  <TextInput
                    type="search"
                    size="sm"
                    label="Filter diff findings"
                    isLabelHidden
                    startIcon="search"
                    placeholder="Filter check, service, ARN"
                    value={filterText}
                    hasClear
                    onChange={setFilterText}
                  />
                </div>
              </div>
            </div>

            <AnimatePresence mode="wait">
              <motion.div
                key={activeTab}
                initial={{ opacity: 0, y: 4 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -4 }}
                transition={{ duration: 0.16, ease: CK_EASE }}
              >
                <Table
                  data={activeItems}
                  columns={diffColumns}
                  idKey="id"
                  density="balanced"
                  hasHover
                  emptyState={
                    <div className="py-8 text-center text-sm text-[var(--color-text-secondary)]">
                      No findings in this category.
                    </div>
                  }
                />
              </motion.div>
            </AnimatePresence>
          </div>
        </>
      ) : null}
    </div>
  );
}
