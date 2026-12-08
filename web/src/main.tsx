import { StrictMode, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { BrowserRouter, Navigate, NavLink, Route, Routes, useLocation } from "react-router";
import { ApiError } from "./api";
import { AuthProvider, useAuth } from "./auth";
import "./style.css";
import Login from "./pages/Login";
import Dashboard from "./pages/Dashboard";
import { NodeDetail, Nodes } from "./pages/Nodes";
import { PolicyEditor, Policies, VersionView } from "./pages/Policies";
import { DeploymentDetail, Deployments } from "./pages/Deployments";
import Events from "./pages/Events";
import Users from "./pages/Users";
import Audit from "./pages/Audit";
import SettingsPage from "./pages/Settings";
import Account from "./pages/Account";

const qc = new QueryClient({
  defaultOptions: {
    queries: {
      refetchOnWindowFocus: false,
      retry: (n, e) => !(e instanceof ApiError && e.status < 500) && n < 2,
    },
  },
});

function Shell({ children }: { children: ReactNode }) {
  const { user, isAdmin, signOut } = useAuth();
  const link = (to: string, label: string) => (
    <NavLink to={to} end={to === "/"} className={({ isActive }) => (isActive ? "active" : "")}>
      {label}
    </NavLink>
  );
  return (
    <div className="shell">
      <nav className="nav" aria-label="Main">
        <div className="brand">
          <img src="/favicon.svg" alt="" width={22} height={22} /> RustyNail
        </div>
        {link("/", "Dashboard")}
        {link("/nodes", "Nodes")}
        {link("/policies", "Policies")}
        {link("/deployments", "Deployments")}
        {link("/events", "Events")}
        {isAdmin && link("/users", "Users")}
        {isAdmin && link("/audit", "Audit log")}
        {isAdmin && link("/settings", "Settings")}
        <div className="nav-foot">
          {link("/account", "Account")}
          <div className="who">
            <strong>{user?.username}</strong>
            <span className={"badge " + (isAdmin ? "info" : "muted")}>{isAdmin ? "admin" : "read-only"}</span>
          </div>
          <button className="link" onClick={() => signOut()}>
            Sign out
          </button>
        </div>
      </nav>
      <main className="main">{children}</main>
    </div>
  );
}

function AdminRoute({ children }: { children: ReactNode }) {
  const { isAdmin } = useAuth();
  if (!isAdmin)
    return (
      <section className="page">
        <h1>Not available</h1>
        <p className="muted">This page is for admins. Your account is read-only.</p>
      </section>
    );
  return <>{children}</>;
}

function App() {
  const { user, loading } = useAuth();
  const loc = useLocation();
  if (loading) return <p className="muted center">Loading…</p>;
  if (!user) {
    if (loc.pathname !== "/login") return <Navigate to="/login" replace state={{ from: loc.pathname }} />;
    return <Login />;
  }
  return (
    <Shell>
      <Routes>
        <Route path="/" element={<Dashboard />} />
        <Route path="/login" element={<Navigate to="/" replace />} />
        <Route path="/nodes" element={<Nodes />} />
        <Route path="/nodes/:id" element={<NodeDetail />} />
        <Route path="/policies" element={<Policies />} />
        <Route path="/policies/:id" element={<PolicyEditor />} />
        <Route path="/versions/:id" element={<VersionView />} />
        <Route path="/deployments" element={<Deployments />} />
        <Route path="/deployments/:id" element={<DeploymentDetail />} />
        <Route path="/events" element={<Events />} />
        <Route path="/users" element={<AdminRoute><Users /></AdminRoute>} />
        <Route path="/audit" element={<AdminRoute><Audit /></AdminRoute>} />
        <Route path="/settings" element={<AdminRoute><SettingsPage /></AdminRoute>} />
        <Route path="/account" element={<Account />} />
        <Route path="*" element={<section className="page"><h1>Not found</h1></section>} />
      </Routes>
    </Shell>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={qc}>
      <BrowserRouter>
        <AuthProvider>
          <App />
        </AuthProvider>
      </BrowserRouter>
    </QueryClientProvider>
  </StrictMode>,
);
