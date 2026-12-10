export type Role = "admin" | "viewer";
export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type VulnStatus = "open" | "acknowledged" | "fixed" | "false_positive";
export type ReportStatus = "pending" | "processed" | "failed";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
export const STATUSES: VulnStatus[] = ["open", "acknowledged", "fixed", "false_positive"];
export const TOOLS = ["gitleaks", "semgrep", "trivy", "checkov", "hadolint", "zap"] as const;

export const SEVERITY_LABELS: Record<Severity, string> = {
  critical: "Critique",
  high: "Haute",
  medium: "Moyenne",
  low: "Faible",
  info: "Info",
};

export const STATUS_LABELS: Record<VulnStatus, string> = {
  open: "Ouverte",
  acknowledged: "Prise en compte",
  fixed: "Corrigée",
  false_positive: "Faux positif",
};

export const REPORT_STATUS_LABELS: Record<ReportStatus, string> = {
  pending: "En attente",
  processed: "Traité",
  failed: "Rejeté",
};

export interface User {
  id: number;
  email: string;
  role: Role;
  is_active: boolean;
  created_at: string;
}

export interface Vulnerability {
  id: number;
  tool: string;
  rule_id: string;
  title: string;
  description: string | null;
  severity: Severity;
  location: string | null;
  status: VulnStatus;
  first_seen: string;
  last_seen: string;
}

export interface Page<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

export interface Report {
  id: number;
  tool: string;
  source: string;
  status: ReportStatus;
  error: string | null;
  received_at: string;
  processed_at: string | null;
}

export interface Stats {
  open_by_severity: Record<Severity, number>;
  open_by_tool: Record<string, number>;
  by_status: Record<VulnStatus, number>;
  new_last_30_days: { day: string; new: number }[];
}
