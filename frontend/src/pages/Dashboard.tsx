import { useEffect, useState } from "react";

import { useAuth } from "../auth";
import { ApiError, api } from "../api";
import { BarList, ErrorMessage, Trend } from "../components/ui";
import type { Stats } from "../types";
import { SEVERITIES, SEVERITY_LABELS, STATUS_LABELS, STATUSES } from "../types";

export function Dashboard() {
  const { call } = useAuth();
  const [stats, setStats] = useState<Stats | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    call(api.stats)
      .then(setStats)
      .catch((err) => setError(err instanceof ApiError ? err.message : "Erreur de chargement."));
  }, [call]);

  if (error) return <ErrorMessage message={error} />;
  if (!stats) return <p className="muted">Chargement…</p>;

  const totalOpen = SEVERITIES.reduce((sum, s) => sum + stats.open_by_severity[s], 0);
  const newThisMonth = stats.new_last_30_days.reduce((sum, d) => sum + d.new, 0);

  return (
    <section>
      <h2>Tableau de bord</h2>

      <div className="kpis">
        <div className="card kpi">
          <span className="kpi-value">{totalOpen}</span>
          <span className="kpi-label">vulnérabilités ouvertes</span>
        </div>
        <div className="card kpi kpi-critical">
          <span className="kpi-value">{stats.open_by_severity.critical}</span>
          <span className="kpi-label">critiques</span>
        </div>
        <div className="card kpi kpi-high">
          <span className="kpi-value">{stats.open_by_severity.high}</span>
          <span className="kpi-label">hautes</span>
        </div>
        <div className="card kpi">
          <span className="kpi-value">{stats.by_status.fixed}</span>
          <span className="kpi-label">corrigées</span>
        </div>
      </div>

      <div className="grid">
        <div className="card">
          <h3>Ouvertes par gravité</h3>
          <BarList
            label="Vulnérabilités ouvertes par gravité"
            data={SEVERITIES.map((s) => ({
              key: s,
              label: SEVERITY_LABELS[s],
              value: stats.open_by_severity[s],
            }))}
            className={(key) => `sev-bar-${key}`}
          />
        </div>
        <div className="card">
          <h3>Ouvertes par outil</h3>
          <BarList
            label="Vulnérabilités ouvertes par outil"
            data={Object.entries(stats.open_by_tool).map(([tool, value]) => ({
              key: tool,
              label: tool,
              value,
            }))}
          />
        </div>
        <div className="card">
          <h3>Par statut</h3>
          <BarList
            label="Vulnérabilités par statut"
            data={STATUSES.map((s) => ({ key: s, label: STATUS_LABELS[s], value: stats.by_status[s] }))}
          />
        </div>
        <div className="card">
          <h3>Nouvelles détections (30 jours)</h3>
          <p className="muted">{newThisMonth} au total</p>
          <Trend label="Nouvelles vulnérabilités par jour sur 30 jours" data={stats.new_last_30_days} />
        </div>
      </div>
    </section>
  );
}
