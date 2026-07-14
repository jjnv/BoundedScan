import React, { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, FileBarChart, FileJson, FileText, Plus } from "lucide-react";
import { api, apiUrl } from "../api";
import { useAppNotice } from "../App";
import { Button, Empty, PageHeader, Panel, Select } from "../ui";

export default function ReportsPage() {
  const notify = useAppNotice();
  const client = useQueryClient();
  const campaigns = useQuery({
    queryKey: ["campaigns", "reports"],
    queryFn: () => api("/api/v1/campaigns?page_size=100"),
  });
  const reports = useQuery({
    queryKey: ["reports"],
    queryFn: () => api("/api/v1/reports"),
  });
  const [form, setForm] = useState({
    campaign_id: "",
    format: "pdf",
    audience: "technical",
  });
  useEffect(() => {
    if (!form.campaign_id && campaigns.data?.items?.[0])
      setForm((value) => ({
        ...value,
        campaign_id: campaigns.data.items[0].id,
      }));
  }, [campaigns.data, form.campaign_id]);
  const generate = useMutation({
    mutationFn: () =>
      api("/api/v1/reports", { method: "POST", body: JSON.stringify(form) }),
    onSuccess: () => {
      client.invalidateQueries({ queryKey: ["reports"] });
      notify("success", "Informe generado y listo para descargar.");
    },
    onError: (error) => notify("error", error.message),
  });
  const iconFor = (format) =>
    format === "pdf" ? FileText : format === "json" ? FileJson : FileBarChart;
  return (
    <>
      <PageHeader
        title="Informes"
        description="Entregables técnicos y ejecutivos con alcance, evidencia y remediación."
      />
      <section className="report-layout">
        <Panel
          title="Generar informe"
          subtitle="Usa los resultados persistentes de una campaña"
          icon={Plus}
        >
          <form
            onSubmit={(event) => {
              event.preventDefault();
              generate.mutate();
            }}
          >
            <Select
              label="Campaña"
              value={form.campaign_id}
              onChange={(campaign_id) => setForm({ ...form, campaign_id })}
              options={(campaigns.data?.items || []).map((item) => [
                item.id,
                item.name,
              ])}
              placeholder="Sin campañas"
            />
            <Select
              label="Formato"
              value={form.format}
              onChange={(format) => setForm({ ...form, format })}
              options={[
                ["pdf", "PDF"],
                ["html", "HTML"],
                ["json", "JSON"],
              ]}
            />
            <Select
              label="Audiencia"
              value={form.audience}
              onChange={(audience) => setForm({ ...form, audience })}
              options={[
                ["technical", "Técnica"],
                ["executive", "Ejecutiva"],
              ]}
            />
            <Button
              type="submit"
              icon={FileBarChart}
              loading={generate.isPending}
            >
              Generar informe
            </Button>
          </form>
        </Panel>
        <Panel
          title="Biblioteca"
          subtitle={`${reports.data?.length || 0} informes disponibles`}
          icon={FileBarChart}
        >
          <div className="report-list">
            {reports.data?.map((report) => {
              const Icon = iconFor(report.format);
              return (
                <article key={report.id}>
                  <span>
                    <Icon size={20} />
                  </span>
                  <div>
                    <strong>
                      {campaigns.data?.items?.find(
                        (item) => item.id === report.campaign_id,
                      )?.name || "Campaña"}
                    </strong>
                    <small>
                      {report.audience} · {report.format.toUpperCase()} ·{" "}
                      {new Date(report.created_at).toLocaleString()}
                    </small>
                  </div>
                  <a
                    className="icon-button"
                    title="Descargar"
                    href={apiUrl(`/api/v1/reports/${report.id}/download`)}
                  >
                    <Download size={17} />
                  </a>
                </article>
              );
            })}
            {!reports.data?.length && (
              <Empty
                title="Sin informes"
                text="Genera el primer entregable desde una campaña completada."
              />
            )}
          </div>
        </Panel>
      </section>
    </>
  );
}
