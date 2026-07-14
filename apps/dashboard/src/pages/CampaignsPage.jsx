import React, { useEffect, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useSearchParams } from "react-router-dom";
import {
  CalendarClock,
  CheckCircle2,
  Circle,
  Clock3,
  Crosshair,
  FileSearch,
  Play,
  Plus,
  Radar,
  Square,
  XCircle,
} from "lucide-react";
import { api, apiUrl } from "../api";
import { useAppNotice } from "../App";
import {
  Button,
  Empty,
  Field,
  PageHeader,
  Panel,
  Progress,
  Select,
  Status,
  humanize,
} from "../ui";

const initialForm = {
  name: "Baseline web semanal",
  scope_id: "",
  targets: "",
  profile: "web_baseline",
  environment: "staging",
  rate_limit_rps: 5,
  max_requests: 500,
  max_crawl_depth: 2,
  max_urls: 500,
  schedule_cron: "",
};

function useCampaignEvents(campaignId, active) {
  const client = useQueryClient();
  useEffect(() => {
    if (!campaignId || !active) return undefined;
    const source = new EventSource(
      apiUrl(`/api/v1/campaigns/${campaignId}/events`),
      { withCredentials: true },
    );
    const refresh = () => {
      client.invalidateQueries({ queryKey: ["campaign", campaignId] });
      client.invalidateQueries({ queryKey: ["campaigns"] });
      client.invalidateQueries({ queryKey: ["overview"] });
    };
    [
      "stage.started",
      "stage.completed",
      "campaign.completed",
      "campaign.failed",
      "campaign.cancelled",
    ].forEach((name) => source.addEventListener(name, refresh));
    source.onerror = () => source.close();
    return () => source.close();
  }, [campaignId, active, client]);
}

export default function CampaignsPage() {
  const [params, setParams] = useSearchParams();
  const selectedId = params.get("selected");
  const [showCreate, setShowCreate] = useState(false);
  const [form, setForm] = useState(initialForm);
  const client = useQueryClient();
  const notify = useAppNotice();
  const scopes = useQuery({
    queryKey: ["scopes"],
    queryFn: () => api("/api/v1/scopes?page_size=100"),
  });
  const campaigns = useQuery({
    queryKey: ["campaigns"],
    queryFn: () => api("/api/v1/campaigns?page_size=100"),
    refetchInterval: 10_000,
  });
  const selectedCampaign = campaigns.data?.items?.find(
    (item) => item.id === selectedId,
  );
  const detail = useQuery({
    queryKey: ["campaign", selectedId],
    queryFn: () => api(`/api/v1/campaigns/${selectedId}`),
    enabled: Boolean(selectedId),
    refetchInterval: selectedCampaign?.state === "running" ? 2_000 : false,
  });
  useCampaignEvents(
    selectedId,
    ["queued", "running", "cancelling"].includes(selectedCampaign?.state),
  );
  useEffect(() => {
    if (!form.scope_id && scopes.data?.items?.[0])
      setForm((value) => ({
        ...value,
        scope_id: scopes.data.items[0].id,
        targets: scopes.data.items[0].targets
          .map((target) => target.value)
          .join(","),
      }));
  }, [scopes.data, form.scope_id]);
  const invalidate = () => {
    client.invalidateQueries({ queryKey: ["campaigns"] });
    client.invalidateQueries({ queryKey: ["campaign"] });
    client.invalidateQueries({ queryKey: ["overview"] });
  };
  const create = useMutation({
    mutationFn: () =>
      api("/api/v1/campaigns", {
        method: "POST",
        body: JSON.stringify({
          ...form,
          targets: form.targets
            .split(",")
            .map((item) => item.trim())
            .filter(Boolean),
          rate_limit_rps: Number(form.rate_limit_rps),
          max_requests: Number(form.max_requests),
          max_crawl_depth: Number(form.max_crawl_depth),
          max_urls: Number(form.max_urls),
          schedule_cron: form.schedule_cron || null,
        }),
      }),
    onSuccess: (campaign) => {
      invalidate();
      setShowCreate(false);
      setParams({ selected: campaign.id });
      notify("success", "Campaña creada y lista para ejecutar.");
    },
    onError: (error) => notify("error", error.message),
  });
  const run = useMutation({
    mutationFn: (id) => api(`/api/v1/campaigns/${id}/run`, { method: "POST" }),
    onSuccess: (_, id) => {
      invalidate();
      setParams({ selected: id });
      notify(
        "success",
        "Campaña encolada. El progreso se actualizará en tiempo real.",
      );
    },
    onError: (error) => notify("error", error.message),
  });
  const cancel = useMutation({
    mutationFn: (id) =>
      api(`/api/v1/campaigns/${id}/cancel`, { method: "POST" }),
    onSuccess: invalidate,
    onError: (error) => notify("error", error.message),
  });
  return (
    <>
      <PageHeader
        title="Campañas"
        description="Orquesta discovery, probing, crawl, validación, inteligencia y reporting."
        action={
          <Button icon={Plus} onClick={() => setShowCreate((value) => !value)}>
            {showCreate ? "Cerrar" : "Nueva campaña"}
          </Button>
        }
      />
      {showCreate && (
        <Panel
          title="Nueva campaña web"
          subtitle="Los límites se aplican a cada ejecución y se revalidan entre etapas"
          icon={Radar}
          className="creation-panel"
        >
          <form
            className="campaign-form"
            onSubmit={(event) => {
              event.preventDefault();
              create.mutate();
            }}
          >
            <Field
              label="Nombre"
              value={form.name}
              onChange={(name) => setForm({ ...form, name })}
            />
            <Select
              label="Scope"
              value={form.scope_id}
              onChange={(scope_id) => {
                const scope = scopes.data?.items?.find(
                  (item) => item.id === scope_id,
                );
                setForm({
                  ...form,
                  scope_id,
                  targets:
                    scope?.targets?.map((target) => target.value).join(",") ||
                    form.targets,
                });
              }}
              options={(scopes.data?.items || []).map((scope) => [
                scope.id,
                scope.name,
              ])}
              placeholder="Selecciona un scope"
            />
            <Field
              label="Targets"
              value={form.targets}
              onChange={(targets) => setForm({ ...form, targets })}
            />
            <Select
              label="Perfil"
              value={form.profile}
              onChange={(profile) => setForm({ ...form, profile })}
              options={[
                ["web_baseline", "Baseline web"],
                ["web_deep_non_destructive", "Web profunda no destructiva"],
              ]}
            />
            <Select
              label="Entorno"
              value={form.environment}
              onChange={(environment) => setForm({ ...form, environment })}
              options={[
                ["lab", "Lab"],
                ["staging", "Staging"],
                ["production", "Producción"],
              ]}
            />
            <Field
              label="RPS"
              type="number"
              min="1"
              max="20"
              value={form.rate_limit_rps}
              onChange={(rate_limit_rps) =>
                setForm({ ...form, rate_limit_rps })
              }
            />
            <Field
              label="Presupuesto"
              type="number"
              min="10"
              max="10000"
              value={form.max_requests}
              onChange={(max_requests) => setForm({ ...form, max_requests })}
            />
            <Field
              label="Máximo de URLs"
              type="number"
              min="10"
              max="5000"
              value={form.max_urls}
              onChange={(max_urls) => setForm({ ...form, max_urls })}
            />
            <Field
              label="Programación cron opcional"
              required={false}
              value={form.schedule_cron}
              placeholder="0 2 * * 1"
              onChange={(schedule_cron) => setForm({ ...form, schedule_cron })}
            />
            <Button type="submit" icon={Plus} loading={create.isPending}>
              Crear campaña
            </Button>
          </form>
        </Panel>
      )}
      <section className="campaign-layout">
        <Panel
          title="Cola de campañas"
          subtitle={`${campaigns.data?.total || 0} campañas registradas`}
          icon={Radar}
          className="campaign-list"
        >
          <div className="stack-list">
            {campaigns.data?.items?.map((campaign) => (
              <button
                className={
                  selectedId === campaign.id
                    ? "campaign-card selected"
                    : "campaign-card"
                }
                key={campaign.id}
                onClick={() => setParams({ selected: campaign.id })}
              >
                <div>
                  <strong>{campaign.name}</strong>
                  <small>
                    {humanize(campaign.profile)} · {campaign.targets.join(", ")}
                  </small>
                </div>
                <Status value={campaign.state} />
                <Progress value={campaign.progress} />
                <span>
                  {campaign.progress}% · {campaign.findings_created} nuevos
                </span>
              </button>
            ))}
            {!campaigns.data?.items?.length && (
              <Empty
                title="Sin campañas"
                text="Crea una campaña o prepara el laboratorio de demostración."
              />
            )}
          </div>
        </Panel>
        <Panel
          title={detail.data?.campaign?.name || "Detalle de campaña"}
          subtitle={
            detail.data
              ? `${humanize(detail.data.campaign.profile)} · ${detail.data.campaign.environment}`
              : "Selecciona una campaña para inspeccionarla"
          }
          icon={FileSearch}
          className="campaign-detail"
          action={
            detail.data && (
              <div className="row-actions">
                {["draft", "completed", "failed", "cancelled"].includes(
                  detail.data.campaign.state,
                ) && (
                  <Button
                    icon={Play}
                    loading={run.isPending}
                    onClick={() => run.mutate(detail.data.campaign.id)}
                  >
                    Ejecutar
                  </Button>
                )}
                {["queued", "running"].includes(detail.data.campaign.state) && (
                  <Button
                    icon={Square}
                    variant="danger"
                    loading={cancel.isPending}
                    onClick={() => cancel.mutate(detail.data.campaign.id)}
                  >
                    Cancelar
                  </Button>
                )}
              </div>
            )
          }
        >
          {detail.data ? (
            <>
              <div className="campaign-summary">
                <div>
                  <strong>{detail.data.campaign.progress}%</strong>
                  <span>progreso</span>
                </div>
                <div>
                  <strong>{detail.data.campaign.endpoints_discovered}</strong>
                  <span>endpoints</span>
                </div>
                <div>
                  <strong>{detail.data.campaign.findings_created}</strong>
                  <span>findings nuevos</span>
                </div>
                <div>
                  <Status value={detail.data.campaign.state} />
                </div>
              </div>
              <Progress value={detail.data.campaign.progress} />
              {detail.data.campaign.error && (
                <div className="inline-warning">
                  {detail.data.campaign.error}
                </div>
              )}
              <div className="stage-timeline">
                {detail.data.stages.map((stage) => (
                  <div className={`stage ${stage.state}`} key={stage.id}>
                    {stage.state === "completed" ? (
                      <CheckCircle2 size={18} />
                    ) : stage.state === "failed" ? (
                      <XCircle size={18} />
                    ) : (
                      <Circle size={18} />
                    )}
                    <div>
                      <strong>{humanize(stage.name)}</strong>
                      <span>{stage.message || "Pendiente"}</span>
                    </div>
                    <small>{stage.item_count} items</small>
                  </div>
                ))}
              </div>
              {detail.data.campaign.schedule_cron && (
                <div className="schedule-note">
                  <CalendarClock size={16} />
                  <span>
                    {detail.data.campaign.schedule_cron} · próxima ejecución{" "}
                    {detail.data.campaign.next_run_at || "por calcular"}
                  </span>
                </div>
              )}
            </>
          ) : (
            <Empty
              title="Sin selección"
              text="El timeline mostrará cada etapa y sus resultados."
            />
          )}
        </Panel>
      </section>
    </>
  );
}
