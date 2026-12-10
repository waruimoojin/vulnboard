/**
 * Tests de sécurité et de comportement du frontend.
 * Menaces couvertes : T06 (XSS), T13 (contrôle d'accès côté interface), gestion de session.
 */
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import { App } from "../App";
import { tokenExpiry } from "../auth";
import { plainText } from "../text";
import { ADMIN, VIEWER, XSS_TITLE, defaultApi, fakeJwt, mockFetch, vuln } from "./helpers";

async function loginAs(email: string) {
  const user = userEvent.setup();
  render(<App />);
  await user.type(screen.getByLabelText("E-mail"), email);
  await user.type(screen.getByLabelText("Mot de passe"), "un-mot-de-passe-solide");
  await user.click(screen.getByRole("button", { name: "Se connecter" }));
  await screen.findByRole("heading", { name: "Tableau de bord" });
  return user;
}

describe("session", () => {
  it("se connecte et affiche le tableau de bord", async () => {
    mockFetch(defaultApi(VIEWER));
    await loginAs(VIEWER.email);
    expect(screen.getByText(VIEWER.email)).toBeInTheDocument();
    const kpi = screen.getByText("vulnérabilités ouvertes").closest(".kpi")!;
    expect(kpi).toHaveTextContent("6");
  });

  it("ne stocke jamais le token dans le navigateur", async () => {
    mockFetch(defaultApi(VIEWER));
    const setItem = vi.spyOn(Storage.prototype, "setItem");
    await loginAs(VIEWER.email);
    expect(setItem).not.toHaveBeenCalled();
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
    expect(document.cookie).toBe("");
  });

  it("envoie le token uniquement dans l'en-tête Authorization, sans cookie", async () => {
    const fetchMock = mockFetch(defaultApi(VIEWER));
    await loginAs(VIEWER.email);
    const statsCall = fetchMock.mock.calls.find(([url]) => String(url).startsWith("/api/v1/stats"));
    const init = statsCall![1]!;
    expect(new Headers(init.headers).get("Authorization")).toMatch(/^Bearer /);
    expect(init.credentials).toBe("omit");
  });

  it("affiche un message générique si les identifiants sont refusés", async () => {
    mockFetch((url) => (url.startsWith("/api/v1/auth/login") ? { status: 401 } : { status: 404 }));
    const user = userEvent.setup();
    render(<App />);
    await user.type(screen.getByLabelText("E-mail"), "x@vulnboard.io");
    await user.type(screen.getByLabelText("Mot de passe"), "mauvais");
    await user.click(screen.getByRole("button", { name: "Se connecter" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("identifiants invalides");
    expect(screen.getByLabelText("Mot de passe")).toHaveValue(""); // champ vidé
  });

  it("revient à l'écran de connexion sur un 401 (token expiré ou révoqué)", async () => {
    const api = defaultApi(VIEWER);
    let expired = false;
    mockFetch((url, init) => (expired && !url.includes("/auth/") ? { status: 401 } : api(url, init)));
    const user = await loginAs(VIEWER.email);
    expired = true;
    await user.click(screen.getByRole("button", { name: "Vulnérabilités" }));
    expect(await screen.findByRole("button", { name: "Se connecter" })).toBeInTheDocument();
    expect(screen.getByText(/Session expirée/)).toBeInTheDocument();
  });

  it("lit l'expiration du JWT", () => {
    const exp = tokenExpiry(fakeJwt(60))!;
    expect(exp - Date.now()).toBeGreaterThan(50_000);
    expect(tokenExpiry("pas-un-jwt")).toBeNull();
  });
});

describe("XSS (T06)", () => {
  it("affiche un titre malveillant comme du texte, sans l'exécuter", async () => {
    mockFetch(defaultApi(VIEWER, [vuln({ title: XSS_TITLE })]));
    const user = await loginAs(VIEWER.email);
    await user.click(screen.getByRole("button", { name: "Vulnérabilités" }));
    expect(await screen.findByText(XSS_TITLE)).toBeInTheDocument(); // texte littéral
    expect(document.querySelector("img")).toBeNull(); // aucune balise créée
    expect((window as unknown as { __pwned?: boolean }).__pwned).toBeUndefined();
  });

  it("n'affiche jamais un emplacement comme un lien cliquable", async () => {
    mockFetch(defaultApi(VIEWER));
    const user = await loginAs(VIEWER.email);
    await user.click(screen.getByRole("button", { name: "Vulnérabilités" }));
    await screen.findByText("javascript:alert(1)");
    expect(document.querySelector('a[href^="javascript:"]')).toBeNull();
  });

  it("plainText retire les balises mais le résultat reste du texte", () => {
    expect(plainText("<p>Un</p><p>Deux<br>Trois</p>")).toBe("Un\nDeux\nTrois");
    expect(plainText('<script>alert(1)</script>')).toBe("alert(1)");
    expect(plainText(null)).toBe("");
  });
});

describe("rôles (T13)", () => {
  it("un viewer voit les statuts sans pouvoir les modifier", async () => {
    mockFetch(defaultApi(VIEWER));
    const user = await loginAs(VIEWER.email);
    await user.click(screen.getByRole("button", { name: "Vulnérabilités" }));
    await screen.findByText("CSP absente");
    expect(screen.queryByLabelText(/Statut de/)).toBeNull();
  });

  it("un admin change un statut", async () => {
    const fetchMock = mockFetch(defaultApi(ADMIN));
    const user = await loginAs(ADMIN.email);
    await user.click(screen.getByRole("button", { name: "Vulnérabilités" }));
    const select = await screen.findByLabelText("Statut de CSP absente");
    await user.selectOptions(select, "false_positive");
    await waitFor(() =>
      expect(fetchMock.mock.calls.some(([, init]) => init?.method === "PATCH")).toBe(true),
    );
    expect(screen.getByLabelText("Statut de CSP absente")).toHaveValue("false_positive");
  });
});

describe("tableau des vulnérabilités", () => {
  it("encode les filtres dans l'URL", async () => {
    const fetchMock = mockFetch(defaultApi(VIEWER));
    const user = await loginAs(VIEWER.email);
    await user.click(screen.getByRole("button", { name: "Vulnérabilités" }));
    await screen.findByText("CSP absente");
    await user.selectOptions(screen.getByLabelText("Gravité"), "critical");
    await waitFor(() => {
      const urls = fetchMock.mock.calls.map(([u]) => String(u));
      expect(urls.some((u) => u.includes("severity=critical") && u.includes("status=open"))).toBe(true);
    });
  });

  it("affiche le détail en texte au clic", async () => {
    mockFetch(defaultApi(VIEWER));
    const user = await loginAs(VIEWER.email);
    await user.click(screen.getByRole("button", { name: "Vulnérabilités" }));
    await user.click(await screen.findByRole("button", { name: "CSP absente" }));
    const row = screen.getByText("Configurer CSP.").closest("tr")!;
    expect(within(row).getByText("10038")).toBeInTheDocument();
  });
});
