import { useEffect, useState } from "react";

import { useAuth } from "../auth";
import { ApiError, api } from "../api";
import { ErrorMessage, ReportBadge } from "../components/ui";
import { formatDate } from "../text";
import type { Report } from "../types";

export function Reports() {
  const { call } = useAuth();
  const [reports, setReports] = useState<Report[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    call(api.reports)
      .then(setReports)
      .catch((err) => setError(err instanceof ApiError ? err.message : "Erreur de chargement."));
  }, [call]);

  return (
    <section>
      <h2>Rapports reçus</h2>
      <p className="muted">
        Chaque scan envoyé à l'API est mis en file, puis traité par le worker.
      </p>
      <ErrorMessage message={error} />
      {reports && (
        <table>
          <thead>
            <tr>
              <th>#</th>
              <th>Outil</th>
              <th>Source</th>
              <th>Reçu le</th>
              <th>Statut</th>
              <th>Détail</th>
            </tr>
          </thead>
          <tbody>
            {reports.length === 0 && (
              <tr>
                <td colSpan={6} className="muted">Aucun rapport reçu pour l'instant.</td>
              </tr>
            )}
            {reports.map((r) => (
              <tr key={r.id}>
                <td>{r.id}</td>
                <td><code>{r.tool}</code></td>
                <td>{r.source}</td>
                <td>{formatDate(r.received_at)}</td>
                <td><ReportBadge status={r.status} /></td>
                <td className="muted">{r.error ?? ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
