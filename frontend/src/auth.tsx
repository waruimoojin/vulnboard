/**
 * Session utilisateur.
 *
 * Le JWT vit UNIQUEMENT en mémoire (état React). Conséquences voulues :
 * - un script injecté (XSS) ne peut pas le lire dans localStorage / sessionStorage ;
 * - fermer ou recharger l'onglet déconnecte ;
 * - la session se ferme automatiquement à l'expiration du token (15 min) ou au premier 401.
 * Voir ADR 0010.
 */
import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";

import { ApiError, api, login as apiLogin } from "./api";
import type { User } from "./types";

interface Session {
  token: string;
  user: User;
}

interface AuthContextValue {
  session: Session | null;
  signIn: (email: string, password: string) => Promise<void>;
  signOut: (reason?: string) => void;
  notice: string | null;
  /** Exécute un appel API ; un 401 ferme la session. */
  call: <T>(fn: (token: string) => Promise<T>) => Promise<T>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

/** Date d'expiration lue dans le JWT (sans vérifier la signature : c'est le rôle de l'API). */
export function tokenExpiry(token: string): number | null {
  try {
    const payload = token.split(".")[1];
    const json = atob(payload.replace(/-/g, "+").replace(/_/g, "/"));
    const exp = JSON.parse(json).exp;
    return typeof exp === "number" ? exp * 1000 : null;
  } catch {
    return null;
  }
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<Session | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const signOut = useCallback((reason?: string) => {
    setSession(null);
    setNotice(reason ?? null);
  }, []);

  const signIn = useCallback(async (email: string, password: string) => {
    const token = await apiLogin(email, password);
    const user = await api.me(token);
    setNotice(null);
    setSession({ token, user });
  }, []);

  // Déconnexion automatique à l'expiration du token
  useEffect(() => {
    if (!session) return;
    const exp = tokenExpiry(session.token);
    if (exp === null) return;
    const timer = window.setTimeout(
      () => signOut("Session expirée, reconnectez-vous."),
      Math.max(exp - Date.now(), 0),
    );
    return () => window.clearTimeout(timer);
  }, [session, signOut]);

  const call = useCallback(
    async <T,>(fn: (token: string) => Promise<T>): Promise<T> => {
      if (!session) throw new ApiError(401, "Non connecté.");
      try {
        return await fn(session.token);
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) {
          signOut("Session expirée, reconnectez-vous.");
        }
        throw err;
      }
    },
    [session, signOut],
  );

  const value = useMemo(
    () => ({ session, signIn, signOut, notice, call }),
    [session, signIn, signOut, notice, call],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth doit être utilisé dans <AuthProvider>");
  return ctx;
}
