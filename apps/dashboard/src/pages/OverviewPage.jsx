import React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  Archive,
  FlaskConical,
  Gauge,
  Play,
  Radar,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api } from "../api";
import { useAppNotice } from "../App";
import {
  Button,
  Empty,
  Metric,
  PageHeader,
  Panel,
  Progress,
  Severity,
  Status,
} from "../ui";

export default function OverviewPage() {
  const navigate = useNavigate();
  const client = useQueryClient();
  const notify = useAppNotice();
  const metadata = useQuery({
    queryKey: ["meta"],
    queryFn: () => api("/api/v1/meta"),
  });
  const metrics = useQuery({
    queryKey: ["overview"],
    queryFn: () => api("/api/v1/overview"),
    refetchInterval: 15_000,
  });
  const campaigns = useQuery({
    queryKey: ["campaigns", "recent"],
    queryFn: () => api("/api/v1/campaigns?page_size=6"),
    refetchInterval: 5_000,
  });
  const findings = useQuery({
    queryKey: ["findings", "overview"],
    queryFn: () => api("/api/v1/findings?page_size=100"),
  });
  const demo = useMutation({
    mutationFn: () => api("/api/v1/demo/reset", { method: "POST" }),
    onSuccess: (result) => {
      client.invalidateQueries();
      notify("success", result.message);
      navigate("/campaigns");
    },
    onError: (error) => notify("error", error.message),
  });
  const value = metrics.data || {
    scopes: 0,
    assets: 0,
    campaigns: 0,
    campaigns_running: 0,
    findings_open: 0,
    findings_high: 0,
    findings_resolved: 0,
    coverage_percent: 0,
  };
  const riskData = ["critical", "high", "medium", "low"].map((risk) => ({
    risk,
    count:
      findings.data?.items?.filter((item) => item.risk.band === risk).length ||
      0,
  }));
  return (
    <>
      <PageHeader
        title="Centro de control"
        description="Cobertura, riesgo y actividad de las campañas autorizadas."
        action={
          metadata.data?.demo_enabled ? (
            <Button
              icon={FlaskConical}
              variant="secondary"
              loading={demo.isPending}
              onClick={() => demo.mutate()}
            >
              Preparar demo
            </Button>
          ) : null
        }
      />
      <section className="metric-grid">
        <Metric
          icon={Archive}
          label="Activos inventariados"
          value={value.assets}
          tone="blue"
        />
        <Metric
          icon={Radar}
          label="Campañas"
          value={value.campaigns}
          tone="teal"
          delta={
            value.campaigns_running
              ? `${value.campaigns_running} en ejecución`
              : "Sin campañas activas"
          }
        />
        <Metric
          icon={ShieldCheck}
          label="Findings abiertos"
          value={value.findings_open}
          tone="green"
        />
        <Metric
          icon={AlertTriangle}
          label="Riesgo alto"
          value={value.findings_high}
          tone="red"
        />
      </section>
      <section className="overview-grid">
        <Panel
          title="Distribución de riesgo"
          subtitle="Findings observados por banda"
          icon={Gauge}
        >
          <div className="chart">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={riskData}>
                <CartesianGrid
                  strokeDasharray="3 3"
                  vertical={false}
                  stroke="#e6ebe9"
                />
                <XAxis dataKey="risk" tickLine={false} axisLine={false} />
                <YAxis
                  allowDecimals={false}
                  tickLine={false}
                  axisLine={false}
                />
                <Tooltip cursor={{ fill: "#f2f6f4" }} />
                <Bar dataKey="count" fill="#28765a" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Panel>
        <Panel
          title="Postura de cobertura"
          subtitle="Scopes con activos confirmados"
          icon={Activity}
        >
          <div className="coverage-score">
            <strong>{value.coverage_percent}%</strong>
            <span>cobertura actual</span>
          </div>
          <Progress value={value.coverage_percent} />
          <div className="coverage-facts">
            <span>
              <b>{value.scopes}</b> scopes
            </span>
            <span>
              <b>{value.findings_resolved}</b> resueltos
            </span>
            <span>
              <b>{value.campaigns_running}</b> activos
            </span>
          </div>
        </Panel>
      </section>
      <Panel
        title="Campañas recientes"
        subtitle="Estado operativo y progreso"
        icon={Radar}
        className="table-panel"
        action={
          <Button variant="ghost" onClick={() => navigate("/campaigns")}>
            Ver todas
          </Button>
        }
      >
        <div className="data-table campaign-table">
          <div className="table-row table-head">
            <span>Campaña</span>
            <span>Perfil</span>
            <span>Progreso</span>
            <span>Estado</span>
            <span>Nuevos</span>
          </div>
          {campaigns.data?.items?.map((campaign) => (
            <div
              className="table-row clickable"
              key={campaign.id}
              onClick={() => navigate(`/campaigns?selected=${campaign.id}`)}
            >
              <div>
                <strong>{campaign.name}</strong>
                <small>{campaign.targets.join(", ")}</small>
              </div>
              <code>{campaign.profile.replaceAll("_", " ")}</code>
              <div className="compact-progress">
                <Progress value={campaign.progress} />
                <span>{campaign.progress}%</span>
              </div>
              <Status value={campaign.state} />
              <strong>{campaign.findings_created}</strong>
            </div>
          ))}
          {!campaigns.data?.items?.length && (
            <Empty
              title="Sin campañas"
              text="Prepara la demo o crea una campaña desde el módulo de campañas."
              action={
                <Button icon={Play} onClick={() => navigate("/campaigns")}>
                  Crear campaña
                </Button>
              }
            />
          )}
        </div>
      </Panel>
    </>
  );
}
