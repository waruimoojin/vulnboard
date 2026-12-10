import { Fragment, useCallback, useEffect, useState } from "react";

import { useAuth } from "../auth";
import { ApiError, api } from "../api";
import { ErrorMessage, SeverityBadge, StatusBadge } from "../components/ui";
import { formatDate, plainText } from "../text";
import type { Page, Vulnerability, VulnStatus } from "../types";
import { SEVERITIES, SEVERITY_LABELS, STATUS_LABELS, STATUSES, TOOLS } from "../types";

const PAGE_SIZE = 25;

export function Vulnerabilities() {
  const { call, session } = useAuth();
  const isAdmin = session?.user.role === "admin";

  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("open");
  const [tool, setTool] = useState("");
  const [offset, setOffset] = useState(0);
  const [page, setPage] = useState<Page<Vulnerability> | null>(null);
  const [expanded, setExpanded] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    setError(null);
    call((t) => api.vulnerabilities(t, { severity, status, tool, limit: PAGE_SIZE, offset }))
      .then(setPage)
      .catch((err) => setError(err instanceof ApiError ? err.message : "Erreur de chargement."));
  }, [call, severity, status, tool, offset]);

  useEffect(load, [load]);

  async function changeStatus(id: number, next: VulnStatus) {
    try {
      const updated = await call((t) => api.setStatus(t, id, next));
      setPage((p) => p && { ...p, items: p.items.map((v) => (v.id === id ? updated : v)) });
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Modification impossible.");
    }
  }

  function filter(setter: (v: string) => void) {
    return (value: string) => {
      setter(value);
      setOffset(0);
    };
  }

  return (
    <section>
      <h2>Vulnérabilités</h2>

      <div className="filters">
        <Select label="Gravité" value={severity} onChange={filter(setSeverity)}
          options={SEVERITIES.map((s) => [s, SEVERITY_LABELS[s]])} />
        <Select label="Statut" value={status} onChange={filter(setStatus)}
          options={STATUSES.map((s) => [s, STATUS_LABELS[s]])} />
        <Select label="Outil" value={tool} onChange={filter(setTool)}
          options={TOOLS.map((t) => [t, t])} />
      </div>

      <ErrorMessage message={error} />

      {page && (
        <>
          <table>
            <thead>
              <tr>
                <th>Gravité</th>
                <th>Titre</th>
                <th>Outil</th>
                <th>Emplacement</th>
                <th>Vue le</th>
                <th>Statut</th>
              </tr>
            </thead>
            <tbody>
              {page.items.length === 0 && (
                <tr>
                  <td colSpan={6} className="muted">Aucune vulnérabilité pour ces filtres.</td>
                </tr>
              )}
              {page.items.map((v) => (
                <Fragment key={v.id}>
                  <tr>
                    <td><SeverityBadge severity={v.severity} /></td>
                    <td>
                      {/* Titre affiché comme texte : jamais interprété comme du HTML */}
                      <button className="link" aria-expanded={expanded === v.id}
                        onClick={() => setExpanded(expanded === v.id ? null : v.id)}>
                        {v.title}
                      </button>
                    </td>
                    <td><code>{v.tool}</code></td>
                    {/* Emplacement jamais transformé en lien (pas d'URL javascript:) */}
                    <td className="location">{v.location ?? "—"}</td>
                    <td>{formatDate(v.last_seen)}</td>
                    <td>
                      {isAdmin ? (
                        <select aria-label={`Statut de ${v.title}`} value={v.status}
                          onChange={(e) => changeStatus(v.id, e.target.value as VulnStatus)}>
                          {STATUSES.map((s) => (
                            <option key={s} value={s}>{STATUS_LABELS[s]}</option>
                          ))}
                        </select>
                      ) : (
                        <StatusBadge status={v.status} />
                      )}
                    </td>
                  </tr>
                  {expanded === v.id && (
                    <tr className="details">
                      <td colSpan={6}>
                        <p><strong>Règle :</strong> <code>{v.rule_id}</code></p>
                        <p className="pre">{plainText(v.description) || "Pas de description."}</p>
                        <p className="muted">Première détection : {formatDate(v.first_seen)}</p>
                      </td>
                    </tr>
                  )}
                </Fragment>
              ))}
            </tbody>
          </table>

          <div className="pager">
            <button disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}>
              Précédent
            </button>
            <span>
              {page.total === 0 ? 0 : offset + 1}–{Math.min(offset + PAGE_SIZE, page.total)} sur {page.total}
            </span>
            <button disabled={offset + PAGE_SIZE >= page.total}
              onClick={() => setOffset(offset + PAGE_SIZE)}>
              Suivant
            </button>
          </div>
        </>
      )}
    </section>
  );
}

function Select({ label, value, onChange, options }: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  options: [string, string][];
}) {
  return (
    <label>
      {label}
      <select value={value} onChange={(e) => onChange(e.target.value)}>
        <option value="">Tous</option>
        {options.map(([v, l]) => (
          <option key={v} value={v}>{l}</option>
        ))}
      </select>
    </label>
  );
}
