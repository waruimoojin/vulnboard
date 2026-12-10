import type { ReportStatus, Severity, VulnStatus } from "../types";
import { REPORT_STATUS_LABELS, SEVERITY_LABELS, STATUS_LABELS } from "../types";

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={`badge sev-${severity}`}>{SEVERITY_LABELS[severity]}</span>;
}

export function StatusBadge({ status }: { status: VulnStatus }) {
  return <span className={`badge status-${status}`}>{STATUS_LABELS[status]}</span>;
}

export function ReportBadge({ status }: { status: ReportStatus }) {
  return <span className={`badge report-${status}`}>{REPORT_STATUS_LABELS[status]}</span>;
}

export function ErrorMessage({ message }: { message: string | null }) {
  if (!message) return null;
  return (
    <p className="error" role="alert">
      {message}
    </p>
  );
}

/** Barres horizontales : une ligne par catégorie, largeur proportionnelle. */
export function BarList({
  data,
  label,
  className,
}: {
  data: { key: string; label: string; value: number }[];
  label: string;
  className?: (key: string) => string;
}) {
  const max = Math.max(1, ...data.map((d) => d.value));
  if (data.every((d) => d.value === 0)) {
    return <p className="muted">Aucune donnée.</p>;
  }
  return (
    <ul className="barlist" aria-label={label}>
      {data.map((d) => (
        <li key={d.key}>
          <span className="barlist-label">{d.label}</span>
          <span className="barlist-track">
            <span
              className={`barlist-bar ${className ? className(d.key) : ""}`}
              style={{ width: `${(d.value / max) * 100}%` }}
            />
          </span>
          <span className="barlist-value">{d.value}</span>
        </li>
      ))}
    </ul>
  );
}

/** Histogramme vertical compact pour une série temporelle. */
export function Trend({ data, label }: { data: { day: string; new: number }[]; label: string }) {
  const max = Math.max(1, ...data.map((d) => d.new));
  return (
    <div className="trend" role="img" aria-label={label}>
      {data.map((d) => (
        <span
          key={d.day}
          className="trend-bar"
          title={`${d.day} : ${d.new}`}
          style={{ height: `${Math.max((d.new / max) * 100, d.new ? 6 : 2)}%` }}
        />
      ))}
    </div>
  );
}
