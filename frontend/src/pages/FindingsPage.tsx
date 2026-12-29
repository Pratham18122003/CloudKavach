import { useEffect, useState } from "react";
import { Check, Copy, ExternalLink, RotateCcw, X } from "lucide-react";
import { AnimatePresence, motion } from "framer-motion";
import { useSearchParams } from "react-router-dom";
import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Drawer } from "@astryxdesign/core/Drawer";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { Pagination } from "@astryxdesign/core/Pagination";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Selector } from "@astryxdesign/core/Selector";
import { Table, pixel, proportional } from "@astryxdesign/core/Table";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { api, ApiError } from "../api/client";
import { CheckStatusBadge, SeverityBadge, WorkflowStatusBadge } from "../components/Badges";
import { CK_EASE } from "../lib/motion";
import type { FindingDetail, FindingSummary, WorkflowStatus } from "../types/api";

const PAGE_SIZE = 20;
const SEVERITY_TABS = ["ALL", "Critical", "High", "Medium", "Low", "Informational"];
const WORKFLOW_OPTIONS: { value: WorkflowStatus; label: string }[] = [
  { value: "open", label: "Open" },
  { value: "in_progress", label: "In progress" },
  { value: "resolved", label: "Resolved" },
  { value: "accepted_risk", label: "Accepted risk" },
];

export function FindingsPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const [q, setQ] = useState(searchParams.get("q") ?? "");
  const [severity, setSeverity] = useState(searchParams.get("severity") ?? "");
  const [statusCode, setStatusCode] = useState(searchParams.get("status_code") ?? "");
  const [workflowStatus, setWorkflowStatus] = useState(searchParams.get("workflow_status") ?? "");
  const [service, setService] = useState(searchParams.get("service") ?? "");
  const [region, setRegion] = useState(searchParams.get("region") ?? "");
  const scanId = searchParams.get("scan_id") ?? "";

  const [offset, setOffset] = useState(0);
  const [debouncedQ, setDebouncedQ] = useState(q);
  const [debouncedService, setDebouncedService] = useState(service);
  const [debouncedRegion, setDebouncedRegion] = useState(region);
  const [items, setItems] = useState<FindingSummary[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [selectedDetail, setSelectedDetail] = useState<FindingDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [updatingStatus, setUpdatingStatus] = useState(false);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [bulkUpdating, setBulkUpdating] = useState(false);
  const [copiedField, setCopiedField] = useState<"arn" | "check" | null>(null);

  useEffect(() => {
    const nextQ = searchParams.get("q") ?? "";
    const nextService = searchParams.get("service") ?? "";
    const nextRegion = searchParams.get("region") ?? "";
    setQ(nextQ);
    setDebouncedQ(nextQ);
    setSeverity(searchParams.get("severity") ?? "");
    setStatusCode(searchParams.get("status_code") ?? "");
    setWorkflowStatus(searchParams.get("workflow_status") ?? "");
    setService(nextService);
    setDebouncedService(nextService);
    setRegion(nextRegion);
    setDebouncedRegion(nextRegion);
    setOffset(0);
  }, [searchParams]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setDebouncedQ(q);
      setDebouncedService(service);
      setDebouncedRegion(region);
    }, 250);
    return () => window.clearTimeout(timer);
  }, [q, service, region]);

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setError(null);
    api
      .listFindings(
        {
          q: debouncedQ.trim() || undefined,
          scan_id: scanId || undefined,
          severity: severity || undefined,
          status_code: statusCode || undefined,
          workflow_status: workflowStatus || undefined,
          service: debouncedService.trim() || undefined,
          region: debouncedRegion.trim() || undefined,
          limit: PAGE_SIZE,
          offset,
        },
        controller.signal
      )
      .then((resp) => {
        setItems(resp.items);
        setTotal(resp.total);
        setSelectedIds([]);
      })
      .catch((err) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        setError(err instanceof ApiError ? err.message : "Failed to load findings.");
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setLoading(false);
        }
      });
    return () => controller.abort();
  }, [
    debouncedQ,
    severity,
    statusCode,
    workflowStatus,
    debouncedService,
    debouncedRegion,
    scanId,
    offset,
  ]);

  const handleWorkflowChange = async (findingId: string, nextStatus: WorkflowStatus) => {
    setUpdatingStatus(true);
    try {
      const updated = await api.updateFindingStatus(findingId, nextStatus);
      setSelectedDetail(updated);
      setItems((prev) =>
        prev.map((row) =>
          row.id === findingId ? { ...row, workflow_status: updated.workflow_status } : row
        )
      );
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to update finding status.");
    } finally {
      setUpdatingStatus(false);
    }
  };

  const handleBulkWorkflowUpdate = async (nextStatus: WorkflowStatus) => {
    if (selectedIds.length === 0) return;
    setBulkUpdating(true);
    setError(null);
    try {
      const updatedList = await Promise.all(
        selectedIds.map((id) => api.updateFindingStatus(id, nextStatus))
      );
      const updatedMap = new Map(updatedList.map((u) => [u.id, u]));
      setItems((prev) =>
        prev.map((row) =>
          updatedMap.has(row.id)
            ? { ...row, workflow_status: updatedMap.get(row.id)!.workflow_status }
            : row
        )
      );
      if (selectedDetail && updatedMap.has(selectedDetail.id)) {
        setSelectedDetail(updatedMap.get(selectedDetail.id)!);
      }
      setSelectedIds([]);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to update selected findings.");
    } finally {
      setBulkUpdating(false);
    }
  };

  const allPageSelected = items.length > 0 && items.every((row) => selectedIds.includes(row.id));
  const toggleSelectAll = () => {
    if (allPageSelected) {
      setSelectedIds([]);
    } else {
      setSelectedIds(items.map((row) => row.id));
    }
  };
  const toggleSelectRow = (id: string) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  const openDetail = async (findingId: string) => {
    setDetailLoading(true);
    setCopiedField(null);
    try {
      const detail = await api.getFinding(findingId);
      setSelectedDetail(detail);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load finding details.");
    } finally {
      setDetailLoading(false);
    }
  };

  const handleCopy = async (field: "arn" | "check", value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedField(field);
      setTimeout(() => setCopiedField(null), 1800);
    } catch {
      setCopiedField(null);
    }
  };

  const resetFilters = () => {
    setQ("");
    setSeverity("");
    setStatusCode("");
    setWorkflowStatus("");
    setService("");
    setRegion("");
    setOffset(0);
    setSearchParams({});
  };

  const clearScanScope = () => {
    const next = new URLSearchParams(searchParams);
    next.delete("scan_id");
    setSearchParams(next);
  };

  const currentPage = Math.floor(offset / PAGE_SIZE) + 1;
  const pageEnd = Math.min(offset + PAGE_SIZE, total);
  const hasFilters = Boolean(scanId || q || severity || statusCode || workflowStatus || service || region);

  const columns = [
    {
      key: "select",
      header: (
        <input
          type="checkbox"
          aria-label="Select all findings on this page"
          checked={allPageSelected}
          onChange={toggleSelectAll}
          className="h-4 w-4 rounded border border-[var(--color-border-control)] accent-[var(--color-accent)] cursor-pointer"
        />
      ),
      width: pixel(44),
      renderCell: (item: FindingSummary) => (
        <input
          type="checkbox"
          aria-label={`Select ${item.check_id}`}
          checked={selectedIds.includes(item.id)}
          onChange={() => toggleSelectRow(item.id)}
          className="h-4 w-4 rounded border border-[var(--color-border-control)] accent-[var(--color-accent)] cursor-pointer"
        />
      ),
    },
    {
      key: "severity",
      header: "Severity",
      width: pixel(116),
      renderCell: (item: FindingSummary) => <SeverityBadge value={item.severity} />,
    },
    {
      key: "status",
      header: "Result",
      width: pixel(104),
      renderCell: (item: FindingSummary) => (
        <CheckStatusBadge value={item.status_code} muted={item.is_muted} />
      ),
    },
    {
      key: "title",
      header: "Check & resource",
      width: proportional(3, { minWidth: 260 }),
      renderCell: (item: FindingSummary) => (
        <div className="min-w-0 space-y-0.5">
          <button
            type="button"
            onClick={() => void openDetail(item.id)}
            className="block w-full text-left text-sm font-medium leading-snug text-[var(--color-text-primary)] hover:text-[var(--color-text-accent)] transition-colors cursor-pointer"
          >
            {item.title}
          </button>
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
      renderCell: (item: FindingSummary) => (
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
      renderCell: (item: FindingSummary) => <WorkflowStatusBadge value={item.workflow_status} />,
    },
    {
      key: "inspect",
      header: "Inspect",
      width: pixel(96),
      align: "end" as const,
      renderCell: (item: FindingSummary) => (
        <Button
          label="Details"
          variant="secondary"
          size="sm"
          onClick={() => void openDetail(item.id)}
        />
      ),
    },
  ];

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <Heading level={1} weight="medium">
            Security findings
          </Heading>
          <Text size="sm" color="secondary">
            Search controls, filter by severity or service, and manage triage lifecycle
          </Text>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {scanId && (
            <span className="inline-flex items-center gap-2 rounded-[8px] border border-[var(--color-border-emphasized)] bg-[var(--color-accent-muted)] px-2.5 py-1 text-xs text-[var(--color-text-primary)]">
              <span className="font-mono tabular-nums">Scan {scanId.slice(0, 8)}</span>
              <button
                type="button"
                aria-label="Clear scan scope filter"
                onClick={clearScanScope}
                className="text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)] cursor-pointer"
              >
                <X size={13} strokeWidth={1.6} aria-hidden="true" />
              </button>
            </span>
          )}
          {hasFilters && (
            <Button
              label="Reset filters"
              variant="secondary"
              size="sm"
              icon={<RotateCcw size={14} strokeWidth={1.5} aria-hidden="true" />}
              onClick={resetFilters}
            />
          )}
        </div>
      </div>

      {/* Astryx TabList for Severity Filtering */}
      <TabList
        value={severity || "ALL"}
        edge="bleed"
        hasDivider
        onChange={(next) => {
          setOffset(0);
          setSeverity(next === "ALL" ? "" : next);
        }}
      >
        {SEVERITY_TABS.map((sev) => (
          <Tab key={sev} value={sev} label={sev === "ALL" ? "All severities" : sev} />
        ))}
      </TabList>

      {/* Filter Bar */}
      <div className="ck-panel rounded-[14px] p-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-3 items-end">
        <div className="sm:col-span-2">
          <TextInput
            type="search"
            label="Search"
            startIcon="search"
            placeholder="Check ID, title, or ARN"
            value={q}
            hasClear
            onChange={(val) => {
              setOffset(0);
              setQ(val);
            }}
          />
        </div>

        <Selector
          label="Result"
          value={statusCode || "ALL"}
          onChange={(val) => {
            setOffset(0);
            setStatusCode(!val || val === "ALL" ? "" : val);
          }}
          options={[
            { value: "ALL", label: "All results" },
            { value: "FAIL", label: "FAIL" },
            { value: "PASS", label: "PASS" },
            { value: "MANUAL", label: "MANUAL" },
            { value: "MUTED", label: "MUTED" },
          ]}
        />

        <Selector
          label="Workflow"
          value={workflowStatus || "ALL"}
          onChange={(val) => {
            setOffset(0);
            setWorkflowStatus(!val || val === "ALL" ? "" : val);
          }}
          options={[
            { value: "ALL", label: "All states" },
            ...WORKFLOW_OPTIONS.map((o) => ({ value: o.value, label: o.label })),
          ]}
        />

        <TextInput
          label="Service"
          placeholder="s3, iam, sqs"
          value={service}
          onChange={(val) => {
            setOffset(0);
            setService(val);
          }}
        />

        <TextInput
          label="Region"
          placeholder="us-east-1"
          value={region}
          onChange={(val) => {
            setOffset(0);
            setRegion(val);
          }}
        />
      </div>

      <AnimatePresence>
        {selectedIds.length > 0 && (
          <motion.div
            initial={{ opacity: 0, y: -4 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -4 }}
            transition={{ duration: 0.16, ease: CK_EASE }}
            className="ck-panel rounded-[12px] px-4 py-2.5 flex flex-wrap items-center justify-between gap-3"
          >
            <span className="font-mono text-xs tabular-nums text-[var(--color-text-primary)]">
              {selectedIds.length} finding{selectedIds.length === 1 ? "" : "s"} selected
            </span>
            <div className="flex flex-wrap items-center gap-1.5">
              {WORKFLOW_OPTIONS.map((opt) => (
                <Button
                  key={opt.value}
                  label={opt.label}
                  variant="secondary"
                  size="sm"
                  isDisabled={bulkUpdating}
                  onClick={() => void handleBulkWorkflowUpdate(opt.value)}
                />
              ))}
              <Button
                label="Clear"
                variant="ghost"
                size="sm"
                onClick={() => setSelectedIds([])}
              />
            </div>
          </motion.div>
        )}
      </AnimatePresence>

      {error && <Banner status="error" title={error} />}

      {/* Findings Table */}
      <div className="ck-panel rounded-[14px] overflow-hidden">
        <Table
          data={items}
          columns={columns}
          idKey="id"
          density="balanced"
          hasHover
          rowCount={total}
          rowIndexStart={offset + 1}
          emptyState={
            <div className="py-10 text-center text-sm text-[var(--color-text-secondary)]">
              {loading ? "Loading findings..." : "No findings match your filters."}
            </div>
          }
        />

        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 px-4 py-3 border-t border-[var(--color-border)] text-xs text-[var(--color-text-secondary)]">
          <span className="tabular-nums">
            Showing {total === 0 ? 0 : offset + 1}–{pageEnd} of {total} findings
          </span>
          <Pagination
            page={currentPage}
            totalItems={total}
            pageSize={PAGE_SIZE}
            size="sm"
            variant="pages"
            onChange={(nextPage) => setOffset((nextPage - 1) * PAGE_SIZE)}
          />
        </div>
      </div>

      {/* Astryx Drawer Inspector */}
      <Drawer
        isOpen={Boolean(selectedDetail || detailLoading)}
        onOpenChange={(isOpen) => {
          if (!isOpen) setSelectedDetail(null);
        }}
        label="Finding details and remediation"
        side="end"
        width={540}
        padding={6}
      >
        {detailLoading && !selectedDetail ? (
          <div className="py-8 text-sm text-[var(--color-text-secondary)]">
            Loading finding metadata...
          </div>
        ) : (
          selectedDetail && (
            <motion.div
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.2, ease: CK_EASE }}
              className="space-y-5"
            >
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs font-medium text-[var(--color-text-accent)] break-all">
                    {selectedDetail.check_id}
                  </span>
                  <Button
                    label={copiedField === "check" ? "Copied" : "Copy ID"}
                    variant="secondary"
                    size="sm"
                    icon={
                      copiedField === "check" ? (
                        <Check size={13} strokeWidth={1.6} aria-hidden="true" />
                      ) : (
                        <Copy size={13} strokeWidth={1.6} aria-hidden="true" />
                      )
                    }
                    onClick={() => void handleCopy("check", selectedDetail.check_id)}
                  />
                </div>
                <Heading level={2} weight="medium">
                  {selectedDetail.title}
                </Heading>
                <div className="flex flex-wrap items-center gap-2.5 pt-1">
                  <SeverityBadge value={selectedDetail.severity} />
                  <CheckStatusBadge
                    value={selectedDetail.status_code}
                    muted={selectedDetail.is_muted}
                  />
                  <WorkflowStatusBadge value={selectedDetail.workflow_status} />
                </div>
              </div>

              <Divider />

              <div className="space-y-2">
                <Text size="xsm" weight="medium" color="secondary" display="block">
                  Workflow triage status
                </Text>
                <SegmentedControl
                  label="Workflow triage status"
                  layout="fill"
                  size="sm"
                  isDisabled={updatingStatus}
                  value={selectedDetail.workflow_status}
                  onChange={(next) =>
                    void handleWorkflowChange(selectedDetail.id, next as WorkflowStatus)
                  }
                >
                  {WORKFLOW_OPTIONS.map((opt) => (
                    <SegmentedControlItem key={opt.value} value={opt.value} label={opt.label} />
                  ))}
                </SegmentedControl>
              </div>

              <div className="rounded-[12px] border border-[var(--color-border)] bg-[var(--color-background-muted)] p-4 space-y-2.5 text-xs">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0 space-y-0.5">
                    <div className="text-[var(--color-text-secondary)]">Resource ARN / ID</div>
                    <div className="font-mono text-[var(--color-text-primary)] break-all">
                      {selectedDetail.resource_id}
                    </div>
                  </div>
                  <Button
                    label={copiedField === "arn" ? "Copied" : "Copy"}
                    variant="secondary"
                    size="sm"
                    icon={
                      copiedField === "arn" ? (
                        <Check size={13} strokeWidth={1.6} aria-hidden="true" />
                      ) : (
                        <Copy size={13} strokeWidth={1.6} aria-hidden="true" />
                      )
                    }
                    onClick={() => void handleCopy("arn", selectedDetail.resource_id)}
                  />
                </div>
                <div className="flex flex-wrap gap-x-6 gap-y-1 pt-1">
                  <div>
                    <span className="text-[var(--color-text-secondary)]">Service: </span>
                    <span className="font-mono font-medium text-[var(--color-text-primary)]">
                      {selectedDetail.service}
                    </span>
                  </div>
                  <div>
                    <span className="text-[var(--color-text-secondary)]">Region: </span>
                    <span className="font-mono font-medium text-[var(--color-text-primary)]">
                      {selectedDetail.region}
                    </span>
                  </div>
                  {selectedDetail.resource_type && (
                    <div>
                      <span className="text-[var(--color-text-secondary)]">Type: </span>
                      <span className="text-[var(--color-text-primary)]">
                        {selectedDetail.resource_type}
                      </span>
                    </div>
                  )}
                </div>
              </div>

              <div className="space-y-1.5">
                <Text size="xsm" weight="medium" color="secondary" display="block">
                  Status detail
                </Text>
                <Text size="sm" color="primary" display="block">
                  {selectedDetail.status_detail || "No status detail provided."}
                </Text>
              </div>

              {selectedDetail.description && (
                <div className="space-y-1.5">
                  <Text size="xsm" weight="medium" color="secondary" display="block">
                    Description
                  </Text>
                  <Text size="sm" color="secondary" display="block">
                    {selectedDetail.description}
                  </Text>
                </div>
              )}

              {selectedDetail.risk_details && (
                <div className="space-y-1.5">
                  <Text size="xsm" weight="medium" color="secondary" display="block">
                    Security risk
                  </Text>
                  <Text size="sm" color="secondary" display="block">
                    {selectedDetail.risk_details}
                  </Text>
                </div>
              )}

              <div className="rounded-[12px] border border-[var(--color-border-emphasized)] bg-[var(--color-accent-muted)] p-4 space-y-2.5">
                <Text size="xsm" weight="medium" color="accent" display="block">
                  Remediation playbook
                </Text>
                <Text size="sm" color="primary" display="block">
                  {selectedDetail.remediation_desc ||
                    "Follow AWS security best practices for this control."}
                </Text>
                {selectedDetail.remediation_references.length > 0 && (
                  <div className="pt-1 space-y-1.5">
                    {selectedDetail.remediation_references.map((url) => (
                      <div key={url} className="flex items-start gap-1.5">
                        <ExternalLink
                          size={13}
                          strokeWidth={1.6}
                          className="text-[var(--color-icon-accent)] mt-1 shrink-0"
                          aria-hidden="true"
                        />
                        <Link href={url} isExternalLink size="xsm">
                          {url}
                        </Link>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {Object.keys(selectedDetail.compliance).length > 0 && (
                <div className="space-y-2">
                  <Text size="xsm" weight="medium" color="secondary" display="block">
                    Compliance frameworks
                  </Text>
                  <div className="flex flex-wrap gap-2">
                    {Object.entries(selectedDetail.compliance).map(([framework, controls]) => (
                      <Badge
                        key={framework}
                        variant="neutral"
                        label={`${framework}: ${
                          Array.isArray(controls) ? controls.join(", ") : String(controls)
                        }`}
                      />
                    ))}
                  </div>
                </div>
              )}
            </motion.div>
          )
        )}
      </Drawer>
    </div>
  );
}
