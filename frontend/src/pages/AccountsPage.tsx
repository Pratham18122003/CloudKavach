import { useCallback, useEffect, useState, type FormEvent } from "react";
import { ArrowUpRight, Play, Plus, ShieldCheck, Trash2 } from "lucide-react";
import { useNavigate } from "react-router-dom";
import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Heading } from "@astryxdesign/core/Heading";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { StatusDot } from "@astryxdesign/core/StatusDot";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { api, ApiError } from "../api/client";
import { ScanStatusBadge, SeverityBadge } from "../components/Badges";
import type { AWSAccount, CustomCheckInfo, FinOpsScanResult, ScanRecord } from "../types/api";

const ROLE_ARN_PATTERN = /^arn:aws[a-z-]*:iam::\d{12}:role\/.+$/;

export function AccountsPage() {
  const navigate = useNavigate();
  const [accounts, setAccounts] = useState<AWSAccount[]>([]);
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [customChecks, setCustomChecks] = useState<CustomCheckInfo[]>([]);
  const [loading, setLoading] = useState(true);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [label, setLabel] = useState("");
  const [authType, setAuthType] = useState<"profile" | "role_arn">("role_arn");
  const [profileName, setProfileName] = useState("");
  const [roleArn, setRoleArn] = useState("");
  const [externalId, setExternalId] = useState("");
  const [defaultRegion, setDefaultRegion] = useState("us-east-1");
  const [includeCustomChecks, setIncludeCustomChecks] = useState(true);
  const [includeFinops, setIncludeFinops] = useState(true);
  const [finopsPreview, setFinopsPreview] = useState<FinOpsScanResult | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const refreshAll = useCallback(async () => {
    setLoading(true);
    try {
      const [acctList, scanList, customList, sampleFinops] = await Promise.all([
        api.listAccounts(),
        api.listScans(),
        api.listCustomChecks().catch(() => []),
        api.getSampleFinops().catch(() => null),
      ]);
      setAccounts(acctList);
      setScans(scanList);
      setCustomChecks(customList);
      setFinopsPreview(sampleFinops);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load accounts.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  const hasActiveScan = scans.some((s) => s.status === "queued" || s.status === "running");

  useEffect(() => {
    if (!hasActiveScan) return;
    const timer = window.setInterval(() => {
      api
        .listScans()
        .then(setScans)
        .catch(() => undefined);
    }, 5000);
    return () => window.clearInterval(timer);
  }, [hasActiveScan]);

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setMessage(null);
    setSubmitting(true);
    try {
      await api.createAccount({
        label,
        auth_type: authType,
        profile_name: authType === "profile" ? profileName : undefined,
        role_arn: authType === "role_arn" ? roleArn : undefined,
        external_id: authType === "role_arn" && externalId.trim() ? externalId.trim() : undefined,
        default_region: defaultRegion,
      });
      setLabel("");
      setProfileName("");
      setRoleArn("");
      setExternalId("");
      setMessage("Read-only AWS account target saved.");
      await refreshAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not save AWS account.");
    } finally {
      setSubmitting(false);
    }
  };

  const handleValidate = async (accountId: string) => {
    setError(null);
    setMessage(null);
    try {
      const res = await api.validateAccount(accountId);
      if (res.valid) {
        setMessage(`STS verified (${res.aws_account_id ?? "account"}): ${res.detail}`);
      } else {
        setError(res.detail);
      }
      await refreshAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Validation failed.");
    }
  };

  const handleTriggerScan = async (accountId: string) => {
    setError(null);
    setMessage(null);
    try {
      const scan = await api.triggerScan({
        aws_account_id: accountId,
        scope: {
          include_custom_checks: includeCustomChecks,
          include_finops: includeFinops,
          finops_mode: includeFinops ? "aws" : "off",
        },
      });
      setMessage(`Scan ${scan.id.slice(0, 8)} queued for worker execution.`);
      await refreshAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not queue scan.");
    }
  };

  const handleDelete = async (accountId: string) => {
    setError(null);
    setMessage(null);
    try {
      await api.deleteAccount(accountId);
      setMessage("AWS account removed.");
      await refreshAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not delete account.");
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <Heading level={1} weight="medium">
            AWS accounts & scans
          </Heading>
          <Text size="sm" color="secondary">
            Configure read-only AWS CLI profiles or IAM role ARNs and dispatch Prowler worker scans
          </Text>
        </div>

        <span className="inline-flex items-center gap-2 self-start rounded-[6px] border border-[var(--color-border)] bg-[var(--color-background-muted)] px-3 py-1 text-xs text-[var(--color-text-secondary)]">
          <StatusDot variant="success" label="Zero stored AWS keys" />
          <span>Read-only STS · Zero stored keys</span>
        </span>
      </div>

      {message && <Banner status="success" title={message} />}
      {error && <Banner status="error" title={error} />}

      {/* Add Account Form */}
      <section className="ck-panel rounded-[14px] p-5 sm:p-6">
        <form onSubmit={handleCreate} className="space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
            <Heading level={2} weight="medium">
              Add read-only AWS target
            </Heading>

            <SegmentedControl
              label="Authentication method"
              size="sm"
              value={authType}
              onChange={(next) => setAuthType(next as "profile" | "role_arn")}
            >
              <SegmentedControlItem value="role_arn" label="IAM role ARN" />
              <SegmentedControlItem value="profile" label="CLI profile" />
            </SegmentedControl>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <TextInput
              label="Account label"
              placeholder="Sandbox audit account"
              isRequired
              value={label}
              onChange={setLabel}
            />

            <TextInput
              label="Default region"
              placeholder="us-east-1"
              isRequired
              value={defaultRegion}
              onChange={setDefaultRegion}
            />

            {authType === "role_arn" ? (
              <>
                <div className="space-y-1">
                  <TextInput
                    label="IAM role ARN (read-only)"
                    placeholder="arn:aws:iam::123456789012:role/CloudKavachReadOnly"
                    isRequired
                    value={roleArn}
                    onChange={setRoleArn}
                  />
                  {roleArn.trim().length > 0 && !ROLE_ARN_PATTERN.test(roleArn.trim()) && (
                    <div className="text-xs text-[var(--color-text-error)]">
                      Expected IAM Role ARN format: arn:aws:iam::123456789012:role/RoleName
                    </div>
                  )}
                </div>
                <TextInput
                  label="External ID"
                  isOptional
                  placeholder="cloudkavach-external-id"
                  value={externalId}
                  onChange={setExternalId}
                />
              </>
            ) : (
              <div className="md:col-span-2">
                <TextInput
                  label="AWS CLI profile name"
                  placeholder="readonly-audit"
                  isRequired
                  value={profileName}
                  onChange={setProfileName}
                />
              </div>
            )}
          </div>

          <div className="flex justify-end pt-1">
            <Button
              type="submit"
              variant="primary"
              isLoading={submitting}
              icon={<Plus size={15} strokeWidth={1.6} aria-hidden="true" />}
              label="Save account"
            />
          </div>
        </form>
      </section>

      {/* Configured Accounts */}
      <section className="ck-panel rounded-[14px] overflow-hidden">
        <div className="px-5 py-4 border-b border-[var(--color-border)] flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div>
            <Heading level={2} weight="medium">
              Configured AWS accounts
            </Heading>
            <Text size="xsm" color="secondary">
              Runs SQS HTTPS, SNS HTTPS, and Lambda concurrency custom checks when selected
            </Text>
          </div>

          <div className="flex flex-wrap items-center gap-4">
            <CheckboxInput
              label="Include 3 custom Prowler checks"
              size="sm"
              value={includeCustomChecks}
              onChange={setIncludeCustomChecks}
            />
            <CheckboxInput
              label="Include FinOps waste scan"
              size="sm"
              value={includeFinops}
              onChange={setIncludeFinops}
            />
          </div>
        </div>

        {loading && accounts.length === 0 ? (
          <div className="p-6 text-sm text-[var(--color-text-secondary)]">Loading accounts...</div>
        ) : accounts.length === 0 ? (
          <div className="p-6 text-sm text-[var(--color-text-secondary)]">
            No AWS accounts added yet.
          </div>
        ) : (
          <div className="divide-y divide-[var(--color-border)]">
            {accounts.map((acc) => {
              const latestForAccount = scans.find((s) => s.aws_account_id === acc.id);
              return (
                <div
                  key={acc.id}
                  className="p-5 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 hover:bg-[var(--color-overlay-hover)] transition-colors"
                >
                  <div className="space-y-1.5 min-w-0">
                    <div className="flex flex-wrap items-center gap-2.5">
                      <span className="text-sm font-medium text-[var(--color-text-primary)]">
                        {acc.label}
                      </span>
                      <Badge variant="neutral" label={acc.auth_type} />
                      {latestForAccount && <ScanStatusBadge value={latestForAccount.status} />}
                    </div>
                    <div className="font-mono text-xs text-[var(--color-text-secondary)] break-words">
                      {acc.auth_type === "role_arn" ? acc.role_arn : `profile: ${acc.profile_name}`} ·{" "}
                      region: {acc.default_region}
                      {acc.aws_account_id ? ` · account: ${acc.aws_account_id}` : ""}
                    </div>
                    <div className="text-xs tabular-nums text-[var(--color-text-secondary)]">
                      {acc.last_validated_at
                        ? `STS verified: ${new Date(acc.last_validated_at).toLocaleString()}`
                        : "STS not yet validated"}
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    <Button
                      label="Validate STS"
                      variant="secondary"
                      size="sm"
                      icon={<ShieldCheck size={14} strokeWidth={1.6} aria-hidden="true" />}
                      onClick={() => void handleValidate(acc.id)}
                    />
                    <Button
                      label="Queue scan"
                      variant="primary"
                      size="sm"
                      icon={<Play size={14} strokeWidth={1.6} aria-hidden="true" />}
                      onClick={() => void handleTriggerScan(acc.id)}
                    />
                    <Button
                      label={`Delete ${acc.label}`}
                      isIconOnly
                      variant="destructive"
                      size="sm"
                      icon={<Trash2 size={14} strokeWidth={1.6} aria-hidden="true" />}
                      onClick={() => void handleDelete(acc.id)}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Custom Prowler Checks */}
      {customChecks.length > 0 && (
        <section className="ck-panel rounded-[14px] overflow-hidden">
          <div className="px-5 py-4 border-b border-[var(--color-border)]">
            <Heading level={2} weight="medium">
              CloudKavach custom Prowler checks ({customChecks.length})
            </Heading>
            <Text size="xsm" color="secondary">
              Loaded from custom_checks/ via --checks-folder when enabled above
            </Text>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 p-5">
            {customChecks.map((chk) => (
              <div
                key={chk.check_id}
                className="rounded-[12px] border border-[var(--color-border)] bg-[var(--color-background-muted)] p-4 space-y-2 hover:border-[var(--color-border-emphasized)] transition-colors"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="rounded-[6px] border border-[var(--color-border)] bg-[var(--color-background-surface)] px-2 py-0.5 font-mono text-[11px] uppercase text-[var(--color-text-secondary)]">
                    {chk.service}
                  </span>
                  <SeverityBadge value={chk.severity} />
                </div>
                <div className="text-sm font-medium text-[var(--color-text-primary)]">{chk.title}</div>
                <div className="font-mono text-[11px] text-[var(--color-text-accent)] break-all">
                  {chk.check_id}
                </div>
                <Text size="xsm" color="secondary" display="block">
                  {chk.description}
                </Text>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* FinOps Waste Detection Preview */}
      {finopsPreview && (
        <section className="ck-panel rounded-[14px] overflow-hidden">
          <div className="px-5 py-4 border-b border-[var(--color-border)] flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
            <div>
              <Heading level={2} weight="medium">
                FinOps waste & tagging audit ({finopsPreview.mode} preview)
              </Heading>
              <Text size="xsm" color="secondary">
                {finopsPreview.summary.estimate_disclaimer}
              </Text>
            </div>
            <div className="flex items-center gap-3">
              <div className="font-mono text-xs tabular-nums text-[var(--color-text-primary)]">
                Est. ~${finopsPreview.summary.estimated_monthly_savings_usd.toFixed(2)}/mo ·{" "}
                {finopsPreview.summary.total_findings} findings
              </div>
              <Button
                label="Open explorer"
                variant="secondary"
                size="sm"
                endContent={<ArrowUpRight size={13} strokeWidth={1.5} aria-hidden="true" />}
                onClick={() => navigate("/finops")}
              />
            </div>
          </div>
          <div className="divide-y divide-[var(--color-border)]">
            {finopsPreview.findings.slice(0, 5).map((item) => (
              <div
                key={`${item.check_id}-${item.resource_id}`}
                className="px-5 py-3 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 text-xs"
              >
                <div className="min-w-0 space-y-0.5">
                  <div className="flex items-center gap-2">
                    <SeverityBadge value={item.severity} />
                    <span className="font-medium text-[var(--color-text-primary)]">{item.title}</span>
                  </div>
                  <div className="font-mono text-[11px] text-[var(--color-text-secondary)] break-all">
                    {item.resource_id} · {item.region}
                  </div>
                </div>
                <span className="font-mono tabular-nums text-[var(--color-text-primary)] shrink-0">
                  {item.estimated_monthly_savings_usd > 0
                    ? `~$${item.estimated_monthly_savings_usd.toFixed(2)}/mo`
                    : "Tagging governance"}
                </span>
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}
