import { vi } from "vitest";

import type { Stats, User, Vulnerability } from "../types";

/** Fabrique un JWT factice (signature non vérifiée côté frontend) expirant dans `seconds`. */
export function fakeJwt(seconds = 900): string {
  const b64 = (o: object) => btoa(JSON.stringify(o)).replace(/=+$/, "");
  return `${b64({ alg: "HS256" })}.${b64({ sub: "1", exp: Math.floor(Date.now() / 1000) + seconds })}.sig`;
}

export const ADMIN: User = {
  id: 1, email: "admin@vulnboard.io", role: "admin", is_active: true, created_at: "2026-12-10T10:00:00Z",
};
export const VIEWER: User = { ...ADMIN, id: 2, email: "viewer@vulnboard.io", role: "viewer" };

export const XSS_TITLE = '<img src=x onerror="window.__pwned=true">Injection';

export function vuln(overrides: Partial<Vulnerability> = {}): Vulnerability {
  return {
    id: 1, tool: "zap", rule_id: "10038", title: "CSP absente", description: "<p>Configurer CSP.</p>",
    severity: "medium", location: "javascript:alert(1)", status: "open",
    first_seen: "2026-12-10T10:00:00Z", last_seen: "2026-12-10T10:00:00Z", ...overrides,
  };
}

export const STATS: Stats = {
  open_by_severity: { critical: 2, high: 1, medium: 3, low: 0, info: 0 },
  open_by_tool: { trivy: 4, zap: 2 },
  by_status: { open: 6, acknowledged: 0, fixed: 5, false_positive: 1 },
  new_last_30_days: Array.from({ length: 30 }, (_, i) => ({ day: `2026-11-${i + 1}`, new: i % 3 })),
};

type Handler = (url: string, init?: RequestInit) => { status: number; body?: unknown };

/** Remplace fetch par un routeur simple ; retourne le mock pour inspecter les appels. */
export function mockFetch(handler: Handler) {
  return vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    const { status, body } = handler(url, init);
    return new Response(body === undefined ? null : JSON.stringify(body), {
      status,
      headers: { "Content-Type": "application/json" },
    });
  });
}

/** Routeur par défaut : connexion OK avec l'utilisateur donné, données de démo. */
export function defaultApi(user: User, items: Vulnerability[] = [vuln()]): Handler {
  return (url, init) => {
    if (url.startsWith("/api/v1/auth/login")) return { status: 200, body: { access_token: fakeJwt() } };
    if (url.startsWith("/api/v1/auth/me")) return { status: 200, body: user };
    if (url.startsWith("/api/v1/stats")) return { status: 200, body: STATS };
    if (url.startsWith("/api/v1/vulnerabilities") && init?.method === "PATCH") {
      const status = JSON.parse(String(init.body)).status;
      return { status: 200, body: { ...items[0], status } };
    }
    if (url.startsWith("/api/v1/vulnerabilities")) {
      return { status: 200, body: { items, total: items.length, limit: 25, offset: 0 } };
    }
    if (url.startsWith("/api/v1/reports")) return { status: 200, body: [] };
    return { status: 404 };
  };
}
