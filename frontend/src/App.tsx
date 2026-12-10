import { useState } from "react";

import { AuthProvider, useAuth } from "./auth";
import { Dashboard } from "./pages/Dashboard";
import { Login } from "./pages/Login";
import { Reports } from "./pages/Reports";
import { Vulnerabilities } from "./pages/Vulnerabilities";

type View = "dashboard" | "vulnerabilities" | "reports";

const VIEWS: [View, string][] = [
  ["dashboard", "Tableau de bord"],
  ["vulnerabilities", "Vulnérabilités"],
  ["reports", "Rapports"],
];

function Shell() {
  const { session, signOut } = useAuth();
  const [view, setView] = useState<View>("dashboard");

  if (!session) return <Login />;

  return (
    <div className="app">
      <header>
        <span className="brand">
          Vuln<span className="accent">Board</span>
        </span>
        <nav>
          {VIEWS.map(([key, label]) => (
            <button key={key} className={view === key ? "active" : ""}
              aria-current={view === key ? "page" : undefined} onClick={() => setView(key)}>
              {label}
            </button>
          ))}
        </nav>
        <span className="user">
          {session.user.email} <span className="role">{session.user.role}</span>
          <button className="ghost" onClick={() => signOut()}>Déconnexion</button>
        </span>
      </header>
      <main>
        {view === "dashboard" && <Dashboard />}
        {view === "vulnerabilities" && <Vulnerabilities />}
        {view === "reports" && <Reports />}
      </main>
    </div>
  );
}

export function App() {
  return (
    <AuthProvider>
      <Shell />
    </AuthProvider>
  );
}
