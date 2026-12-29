export interface UserProfile {
  id: string;
  email: string;
  full_name: string;
  is_active: boolean;
  created_at: string;
}

export interface TokenResponse {
  access_token: string;
  token_type: string;
  user: UserProfile;
}

export interface AWSAccount {
  id: string;
  label: string;
  auth_type: "profile" | "role_arn";
  profile_name: string | null;
  role_arn: string | null;
  external_id: string | null;
  aws_account_id: string | null;
  default_region: string;
  last_validated_at: string | null;
  created_at: string;
}

export interface AWSValidationResult {
  valid: boolean;
  aws_account_id: string | null;
  identity_arn: string | null;
  detail: string;
  validated_at: string | null;
}

export interface FinOpsFinding {
  check_id: string;
  category: "unattached_ebs" | "stale_snapshot" | "idle_ec2" | "gp2_to_gp3" | "missing_tags";
  severity: "High" | "Medium" | "Low";
  service: string;
  region: string;
  resource_id: string;
  title: string;
  detail: string;
  remediation: string;
  estimated_monthly_savings_usd: number;
  is_heuristic_estimate: true;
  tags?: Record<string, string>;
  metadata?: Record<string, unknown>;
}

export interface FinOpsSummary {
  total_findings: number;
  by_category: Record<string, number>;
  by_severity: Record<string, number>;
  by_region?: Record<string, number>;
  savings_by_category?: Record<string, number>;
  savings_by_region?: Record<string, number>;
  resources_scanned?: {
    volumes?: number;
    snapshots?: number;
    instances?: number;
    total?: number;
  };
  tagged_resources_count?: number;
  untagged_resources_count?: number;
  tag_compliance_percent?: number;
  estimated_monthly_savings_usd: number;
  estimated_annual_savings_usd: number;
  is_heuristic_estimate: true;
  estimate_disclaimer: string;
  mode?: "mock" | "aws";
  regions_scanned?: string[];
  scan_id?: string;
}

export interface FinOpsScanResult {
  mode: "mock" | "aws";
  account_id: string | null;
  regions_scanned: string[];
  generated_at: string;
  summary: FinOpsSummary;
  findings: FinOpsFinding[];
  warnings: string[];
  scan_metadata?: {
    duration_ms?: number;
    pricing_reference?: string;
    thresholds?: {
      snapshot_stale_days?: number;
      ec2_idle_cpu_threshold?: number;
      ec2_lookback_days?: number;
      required_tags?: string[];
    };
  };
}

export type ScanRecord = {
  id: string;
  aws_account_id: string;
  status: "queued" | "running" | "completed" | "failed";
  scan_scope: {
    regions?: string[];
    services?: string[];
    checks?: string[];
    include_custom_checks?: boolean;
    include_finops?: boolean;
    finops_mode?: "off" | "mock" | "aws";
  };
  finops_report?: FinOpsScanResult | null;
  prowler_exit_code: number | null;
  score: number | null;
  passed_weight: number;
  failed_weight: number;
  total_findings: number;
  failed_findings: number;
  error_message: string | null;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
};

export type FindingSummary = {
  id: string;
  scan_id: string;
  aws_account_id: string;
  fingerprint: string;
  check_id: string;
  title: string;
  severity: string;
  status_code: string;
  is_muted: boolean;
  is_evaluable: boolean;
  workflow_status: string;
  service: string;
  region: string;
  resource_id: string;
  resource_name: string | null;
  created_at: string;
};

export type FindingDetail = FindingSummary & {
  finding_uid: string;
  description: string | null;
  status_detail: string | null;
  risk_details: string | null;
  remediation_desc: string | null;
  remediation_references: string[];
  resource_type: string | null;
  compliance: Record<string, string[]>;
  first_seen_at: string;
  last_seen_at: string;
};

export interface FindingListResponse {
  items: FindingSummary[];
  total: int_or_number;
  limit: number;
  offset: number;
}

type int_or_number = number;

export interface ChartBucket {
  name: string;
  count: number;
}

export interface DashboardSummary {
  total_accounts: number;
  total_scans: number;
  latest_scan: ScanRecord | null;
  security_score: number | null;
  total_findings: number;
  failed_findings: number;
  severity_breakdown: ChartBucket[];
  status_breakdown: ChartBucket[];
  service_breakdown: ChartBucket[];
  region_breakdown?: ChartBucket[];
  workflow_breakdown?: ChartBucket[];
  compliance_breakdown?: ChartBucket[];
  finops_summary?: FinOpsSummary | null;
  scan_metadata?: {
    is_sample_preview?: boolean;
    duration_seconds?: number | null;
    exit_code_meaning?: string;
    score_weights?: Record<string, number>;
    evaluated_weight_total?: number;
    custom_checks_enabled?: boolean;
    finops_mode?: string;
    services_count?: number;
    regions_count?: number;
  };
  recent_scans: ScanRecord[];
  available_services: string[];
  available_regions: string[];
}

export type WorkflowStatus = "open" | "in_progress" | "resolved" | "accepted_risk";

export type ComparisonFindingItem = {
  id: string;
  fingerprint: string;
  check_id: string;
  title: string;
  severity: string;
  status_code: string;
  workflow_status: string;
  service: string;
  region: string;
  resource_id: string;
};

export interface ScanComparisonResponse {
  target_scan: ScanRecord;
  baseline_scan: ScanRecord | null;
  is_partial_or_failed: boolean;
  warning: string | null;
  score_delta: number | null;
  counts: {
    new: number;
    fixed: number;
    still_open: number;
  };
  new: ComparisonFindingItem[];
  fixed: ComparisonFindingItem[];
  still_open: ComparisonFindingItem[];
}

export interface CustomCheckInfo {
  check_id: string;
  title: string;
  service: string;
  severity: string;
  description: string;
  risk: string;
  remediation: string;
}

export interface ReportRecord {
  id: string;
  scan_id: string;
  format: "csv" | "pdf";
  created_at: string;
}
