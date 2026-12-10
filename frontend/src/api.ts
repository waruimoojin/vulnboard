/**
 * Client HTTP de l'API.
 *
 * - Le token est passé à chaque appel par l'appelant : il n'est stocké nulle part ici,
 *   ni dans localStorage, ni dans sessionStorage, ni dans un cookie (voir auth.tsx).
 * - Toutes les URL sont relatives : le frontend ne parle qu'à son propre domaine
 *   (CSP `connect-src 'self'`).
 * - Les paramètres sont encodés avec URLSearchParams, jamais concaténés à la main.
 */
import type { Page, Report, Stats, User, Vulnerability, VulnStatus } from "./types";

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

async function request<T>(path: string, token: string | null, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (token) headers.set("Authorization", `Bearer ${token}`);

  const res = await fetch(path, { ...init, headers, credentials: "omit" });
  if (!res.ok) {
    // Message générique : le détail technique de l'API n'est pas affiché tel quel
    throw new ApiError(res.status, messageFor(res.status));
  }
  return res.status === 204 ? (undefined as T) : ((await res.json()) as T);
}

function messageFor(status: number): string {
  switch (status) {
    case 401:
      return "Session expirée ou identifiants invalides.";
    case 403:
      return "Action réservée aux administrateurs.";
    case 404:
      return "Élément introuvable.";
    case 422:
      return "Données invalides.";
    case 429:
      return "Trop de tentatives, réessayez dans une minute.";
    default:
      return "Erreur du serveur, réessayez plus tard.";
  }
}

export async function login(email: string, password: string): Promise<string> {
  const body = new URLSearchParams({ username: email, password });
  const data = await request<{ access_token: string }>("/api/v1/auth/login", null, {
    method: "POST",
    body,
  });
  return data.access_token;
}

export const api = {
  me: (token: string) => request<User>("/api/v1/auth/me", token),

  stats: (token: string) => request<Stats>("/api/v1/stats", token),

  vulnerabilities: (
    token: string,
    filters: { severity?: string; status?: string; tool?: string; limit: number; offset: number },
  ) => {
    const params = new URLSearchParams();
    for (const [key, value] of Object.entries(filters)) {
      if (value !== undefined && value !== "") params.set(key, String(value));
    }
    return request<Page<Vulnerability>>(`/api/v1/vulnerabilities?${params}`, token);
  },

  setStatus: (token: string, id: number, status: VulnStatus) =>
    request<Vulnerability>(`/api/v1/vulnerabilities/${encodeURIComponent(id)}`, token, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status }),
    }),

  reports: (token: string) => request<Report[]>("/api/v1/reports?limit=50", token),
};
