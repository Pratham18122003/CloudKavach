import type {
  AWSAccount,
  AWSValidationResult,
  CustomCheckInfo,
  DashboardSummary,
  FindingDetail,
  FindingListResponse,
  FinOpsScanResult,
  ReportRecord,
  ScanComparisonResponse,
  ScanRecord,
  TokenResponse,
  UserProfile,
  WorkflowStatus,
} from "../types/api";

const TOKEN_STORAGE_KEY = "cloudguard_access_token";
const API_BASE = (import.meta.env.VITE_API_BASE_URL ?? "").replace(/\/+$/, "");

export function getStoredToken(): string | null {
  return localStorage.getItem(TOKEN_STORAGE_KEY);
}

export function setStoredToken(token: string | null): void {
  if (token) {
    localStorage.setItem(TOKEN_STORAGE_KEY, token);
  } else {
    localStorage.removeItem(TOKEN_STORAGE_KEY);
  }
}

export class ApiError extends Error {
  status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(init.headers);
  if (!headers.has("Content-Type") && init.body) {
    headers.set("Content-Type", "application/json");
  }
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  const response = await fetch(`${API_BASE}/api${path}`, {
    ...init,
    headers,
  });

  if (response.status === 204) {
    return undefined as T;
  }

  const text = await response.text();
  let parsed: unknown = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = null;
    }
  }

  if (!response.ok) {
    let detail = `Request failed (${response.status})`;
    if (parsed && typeof parsed === "object" && "detail" in parsed) {
      const rawDetail = (parsed as { detail: unknown }).detail;
      if (typeof rawDetail === "string") {
        detail = rawDetail;
      } else if (Array.isArray(rawDetail)) {
        detail = rawDetail
          .map((item) =>
            item && typeof item === "object" && "msg" in item
              ? String((item as { msg: unknown }).msg)
              : JSON.stringify(item)
          )
          .join("; ");
      } else if (rawDetail !== null && rawDetail !== undefined) {
        detail = JSON.stringify(rawDetail);
      }
    }
    throw new ApiError(response.status, detail);
  }

  return parsed as T;
}

export const api = {
  register(payload: { email: string; full_name: string; password: string }): Promise<TokenResponse> {
    return apiFetch<TokenResponse>("/auth/register", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  login(payload: { email: string; password: string }): Promise<TokenResponse> {
    return apiFetch<TokenResponse>("/auth/login", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  me(): Promise<UserProfile> {
    return apiFetch<UserProfile>("/auth/me");
  },

  getDashboardSummary(
    params?: { aws_account_id?: string; scan_id?: string },
    signal?: AbortSignal
  ): Promise<DashboardSummary> {
    const qs = new URLSearchParams();
    if (params?.aws_account_id) qs.set("aws_account_id", params.aws_account_id);
    if (params?.scan_id) qs.set("scan_id", params.scan_id);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return apiFetch<DashboardSummary>(`/dashboard/summary${suffix}`, { signal });
  },

  getSampleDashboard(signal?: AbortSignal): Promise<DashboardSummary> {
    return apiFetch<DashboardSummary>("/dashboard/sample", { signal });
  },

  seedSampleWorkspace(): Promise<DashboardSummary> {
    return apiFetch<DashboardSummary>("/dashboard/sample-workspace", { method: "POST" });
  },

  listAccounts(): Promise<AWSAccount[]> {
    return apiFetch<AWSAccount[]>("/accounts");
  },

  createAccount(payload: {
    label: string;
    auth_type: "profile" | "role_arn";
    profile_name?: string;
    role_arn?: string;
    external_id?: string;
    default_region: string;
  }): Promise<AWSAccount> {
    return apiFetch<AWSAccount>("/accounts", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  validateAccount(accountId: string): Promise<AWSValidationResult> {
    return apiFetch<AWSValidationResult>("/accounts/validate", {
      method: "POST",
      body: JSON.stringify({ account_id: accountId }),
    });
  },

  deleteAccount(accountId: string): Promise<void> {
    return apiFetch<void>(`/accounts/${accountId}`, { method: "DELETE" });
  },

  listScans(params?: { aws_account_id?: string; status?: string }): Promise<ScanRecord[]> {
    const qs = new URLSearchParams();
    if (params?.aws_account_id) qs.set("aws_account_id", params.aws_account_id);
    if (params?.status) qs.set("status", params.status);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return apiFetch<ScanRecord[]>(`/scans${suffix}`);
  },

  triggerScan(payload: {
    aws_account_id: string;
    scope?: {
      regions?: string[];
      services?: string[];
      checks?: string[];
      include_custom_checks?: boolean;
      include_finops?: boolean;
      finops_mode?: "off" | "mock" | "aws";
    };
  }): Promise<ScanRecord> {
    return apiFetch<ScanRecord>("/scans", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  listFindings(
    params: {
      q?: string;
      scan_id?: string;
      aws_account_id?: string;
      severity?: string;
      status_code?: string;
      workflow_status?: string;
      service?: string;
      region?: string;
      limit?: number;
      offset?: number;
    },
    signal?: AbortSignal
  ): Promise<FindingListResponse> {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([key, val]) => {
      if (val !== undefined && val !== "") {
        qs.set(key, String(val));
      }
    });
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return apiFetch<FindingListResponse>(`/findings${suffix}`, { signal });
  },

  getFinding(findingId: string): Promise<FindingDetail> {
    return apiFetch<FindingDetail>(`/findings/${findingId}`);
  },

  updateFindingStatus(findingId: string, workflowStatus: WorkflowStatus): Promise<FindingDetail> {
    return apiFetch<FindingDetail>(`/findings/${findingId}`, {
      method: "PATCH",
      body: JSON.stringify({ workflow_status: workflowStatus }),
    });
  },

  bulkUpdateFindingsStatus(
    findingIds: string[],
    workflowStatus: WorkflowStatus
  ): Promise<{ updated_count: number; workflow_status: WorkflowStatus; finding_ids: string[] }> {
    return apiFetch("/findings/bulk", {
      method: "PATCH",
      body: JSON.stringify({ finding_ids: findingIds, workflow_status: workflowStatus }),
    });
  },

  compareScan(scanId: string, baselineScanId?: string): Promise<ScanComparisonResponse> {
    const qs = new URLSearchParams();
    if (baselineScanId) qs.set("baseline_scan_id", baselineScanId);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return apiFetch<ScanComparisonResponse>(`/scans/${scanId}/compare${suffix}`);
  },

  listCustomChecks(): Promise<CustomCheckInfo[]> {
    return apiFetch<CustomCheckInfo[]>("/checks/custom");
  },

  getSampleFinops(params?: {
    regions?: string[];
    snapshot_stale_days?: number;
    ec2_idle_cpu_threshold?: number;
    ec2_lookback_days?: number;
  }): Promise<FinOpsScanResult> {
    const qs = new URLSearchParams();
    if (params?.regions && params.regions.length > 0) {
      qs.set("regions", params.regions.join(","));
    }
    if (params?.snapshot_stale_days !== undefined) {
      qs.set("snapshot_stale_days", String(params.snapshot_stale_days));
    }
    if (params?.ec2_idle_cpu_threshold !== undefined) {
      qs.set("ec2_idle_cpu_threshold", String(params.ec2_idle_cpu_threshold));
    }
    if (params?.ec2_lookback_days !== undefined) {
      qs.set("ec2_lookback_days", String(params.ec2_lookback_days));
    }
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return apiFetch<FinOpsScanResult>(`/finops/sample${suffix}`);
  },

  runFinopsScan(payload: {
    mode: "mock" | "aws";
    aws_account_id?: string;
    regions?: string[];
    snapshot_stale_days?: number;
    ec2_idle_cpu_threshold?: number;
    ec2_lookback_days?: number;
    required_tags?: string[];
  }): Promise<FinOpsScanResult> {
    return apiFetch<FinOpsScanResult>("/finops/scan", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  createReport(scanId: string, format: "csv" | "pdf"): Promise<ReportRecord> {
    return apiFetch<ReportRecord>("/reports", {
      method: "POST",
      body: JSON.stringify({ scan_id: scanId, format }),
    });
  },

  async downloadReport(reportId: string, fallbackFilename: string): Promise<void> {
    const token = getStoredToken();
    const response = await fetch(`${API_BASE}/api/reports/${reportId}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!response.ok) {
      throw new ApiError(response.status, `Failed to download report (${response.status})`);
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = fallbackFilename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  },
};
