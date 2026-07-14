import React, {
  Component,
  createContext,
  lazy,
  Suspense,
  useContext,
  useEffect,
  useState,
} from "react";
import {
  NavLink,
  Navigate,
  Route,
  Routes,
  useNavigate,
} from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  AlertTriangle,
  Archive,
  Crosshair,
  ScanSearch,
  FileBarChart,
  LayoutDashboard,
  LogOut,
  Radar,
  ShieldCheck,
  Users,
} from "lucide-react";
import { api, loadSession, login, logout } from "./api";
import { Button, Notice } from "./ui";

const OverviewPage = lazy(() => import("./pages/OverviewPage"));
const CampaignsPage = lazy(() => import("./pages/CampaignsPage"));
const InventoryPage = lazy(() => import("./pages/InventoryPage"));
const FindingsPage = lazy(() => import("./pages/FindingsPage"));
const PentestPage = lazy(() => import("./pages/PentestPage"));
const ReportsPage = lazy(() => import("./pages/ReportsPage"));
const AdminPage = lazy(() => import("./pages/AdminPage"));

const NoticeContext = createContext(() => {});
export const useAppNotice = () => useContext(NoticeContext);

class ErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { error: null };
  }

  static getDerivedStateFromError(error) {
    return { error };
  }

  render() {
    if (this.state.error) {
      return (
        <div className="boot-screen error-screen">
          <AlertTriangle size={28} />
          <strong>No se pudo cargar este módulo.</strong>
          <span>{this.state.error.message}</span>
          <Button onClick={() => window.location.reload()}>Reintentar</Button>
        </div>
      );
    }
    return this.props.children;
  }
}

function ServiceUnavailable({ onRetry }) {
  return (
    <div className="boot-screen error-screen">
      <Activity size={30} />
      <strong>La API no está disponible.</strong>
      <span>
        Comprueba que el servicio está iniciado y vuelve a intentarlo.
      </span>
      <Button onClick={onRetry}>Reintentar</Button>
    </div>
  );
}

function LoginScreen({ metadata }) {
  const client = useQueryClient();
  const [email, setEmail] = useState(
    metadata.demo_enabled ? "demo@boundedscan.local" : "",
  );
  const [password, setPassword] = useState(
    metadata.demo_enabled ? "boundedscan-demo-2026!" : "",
  );
  const mutation = useMutation({
    mutationFn: () => login(email, password),
    onSuccess: (result) => client.setQueryData(["session"], result),
  });
  return (
    <main className="login-shell">
      <section className="login-panel">
        <div className="login-brand">
          <span>
            <ScanSearch size={27} />
          </span>
          <div>
            <strong>BoundedScan</strong>
            <small>Web attack surface management</small>
          </div>
        </div>
        <div>
          <span className="eyebrow">ACCESO DE EQUIPO</span>
          <h1>Entrar al control plane</h1>
          <p>
            Opera campañas autorizadas, investiga hallazgos y verifica
            remediaciones.
          </p>
        </div>
        {mutation.error && (
          <Notice type="error">{mutation.error.message}</Notice>
        )}
        <form
          onSubmit={(event) => {
            event.preventDefault();
            mutation.mutate();
          }}
        >
          <label className="field">
            <span>Email</span>
            <input
              required
              autoComplete="username"
              type="email"
              value={email}
              onChange={(event) => setEmail(event.target.value)}
            />
          </label>
          <label className="field">
            <span>Contraseña</span>
            <input
              required
              autoComplete="current-password"
              type="password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
            />
          </label>
          <Button type="submit" icon={ShieldCheck} loading={mutation.isPending}>
            Iniciar sesión
          </Button>
        </form>
        <div className="login-note">
          <ShieldCheck size={17} />
          <span>Sesión revocable, cookie HttpOnly y protección CSRF.</span>
        </div>
      </section>
      <aside className="login-context">
        <div>
          <span className="eyebrow">BOUNDEDSCAN {metadata.version}</span>
          <h2>De la exposición a la remediación.</h2>
          <p>
            Discovery, crawl, validación no destructiva, inteligencia y
            reporting en un único flujo auditable.
          </p>
        </div>
        <div className="login-signals">
          <span>
            <Radar size={18} />
            Pipeline web híbrido
          </span>
          <span>
            <Activity size={18} />
            Progreso en tiempo real
          </span>
          <span>
            <Archive size={18} />
            Evidencia persistente
          </span>
        </div>
      </aside>
    </main>
  );
}

function AppLayout({ session, metadata }) {
  const navigate = useNavigate();
  const client = useQueryClient();
  const [notice, setNotice] = useState(null);
  const health = useQuery({
    queryKey: ["health"],
    queryFn: () => api("/health/ready"),
    refetchInterval: 30_000,
  });
  useEffect(() => {
    const handleUnauthorized = () => {
      client.clear();
      navigate("/");
    };
    window.addEventListener("boundedscan:unauthorized", handleUnauthorized);
    return () =>
      window.removeEventListener("boundedscan:unauthorized", handleUnauthorized);
  }, [client, navigate]);
  const logoutMutation = useMutation({
    mutationFn: logout,
    onSuccess: () => {
      client.clear();
      navigate("/");
    },
  });
  const nav = [
    ["/overview", "Resumen", LayoutDashboard],
    ["/campaigns", "Campañas", Radar],
    ["/inventory", "Inventario", Archive],
    ["/findings", "Hallazgos", ShieldCheck],
    ["/pentest", "Pentest", Crosshair],
    ["/reports", "Informes", FileBarChart],
    ["/admin", "Administración", Users],
  ];
  const notify = (type, text) => {
    setNotice({ type, text });
    window.setTimeout(() => setNotice(null), 4500);
  };
  return (
    <NoticeContext.Provider value={notify}>
      <div className="app-layout">
        <aside className="sidebar">
          <div className="brand">
            <span className="brand-mark">
              <ScanSearch size={22} />
            </span>
            <div>
              <strong>BoundedScan</strong>
              <span>Security control plane</span>
            </div>
          </div>
          <nav aria-label="Navegación principal">
            {nav.map(([path, label, Icon]) => (
              <NavLink
                key={path}
                to={path}
                className={({ isActive }) =>
                  isActive ? "nav-item active" : "nav-item"
                }
              >
                <Icon size={18} />
                <span>{label}</span>
              </NavLink>
            ))}
          </nav>
          <div className="sidebar-user">
            <span className="avatar">
              {session.user.display_name.slice(0, 2).toUpperCase()}
            </span>
            <div>
              <strong>{session.user.display_name}</strong>
              <span>{session.user.role}</span>
            </div>
            <button
              aria-label="Cerrar sesión"
              title="Cerrar sesión"
              onClick={() => logoutMutation.mutate()}
            >
              <LogOut size={16} />
            </button>
          </div>
          <div className="sidebar-status">
            <span
              className={`status-dot ${health.isSuccess ? "ok" : health.isError ? "down" : ""}`}
            />
            <div>
              <strong>
                API{" "}
                {health.isSuccess
                  ? "operativa"
                  : health.isError
                    ? "no disponible"
                    : "comprobando"}
              </strong>
              <span>v{metadata.version} · datos persistentes</span>
            </div>
          </div>
        </aside>
        <main className="workspace">
          {notice && <Notice type={notice.type}>{notice.text}</Notice>}
          <ErrorBoundary>
            <Suspense
              fallback={
                <div className="boot-screen">
                  <ScanSearch size={25} />
                  <span>Cargando módulo...</span>
                </div>
              }
            >
              <Routes>
                <Route path="/overview" element={<OverviewPage />} />
                <Route path="/campaigns" element={<CampaignsPage />} />
                <Route path="/inventory" element={<InventoryPage />} />
                <Route path="/findings" element={<FindingsPage />} />
                <Route path="/pentest" element={<PentestPage />} />
                <Route path="/reports" element={<ReportsPage />} />
                <Route
                  path="/admin"
                  element={<AdminPage session={session} />}
                />
                <Route path="*" element={<Navigate to="/overview" replace />} />
              </Routes>
            </Suspense>
          </ErrorBoundary>
        </main>
      </div>
    </NoticeContext.Provider>
  );
}

export default function App() {
  const metadata = useQuery({
    queryKey: ["meta"],
    queryFn: () => api("/api/v1/meta"),
    retry: 2,
  });
  const session = useQuery({
    queryKey: ["session"],
    queryFn: loadSession,
    retry: false,
  });
  if (metadata.isLoading || session.isLoading)
    return (
      <div className="boot-screen">
        <ScanSearch size={32} />
        <span>Iniciando control plane...</span>
      </div>
    );
  if (metadata.isError)
    return (
      <ServiceUnavailable
        onRetry={() => {
          metadata.refetch();
          session.refetch();
        }}
      />
    );
  if (session.isError && session.error?.status !== 401)
    return <ServiceUnavailable onRetry={() => session.refetch()} />;
  if (session.isError) return <LoginScreen metadata={metadata.data} />;
  return <AppLayout session={session.data} metadata={metadata.data} />;
}
