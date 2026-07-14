import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Bot,
  CheckSquare,
  Download,
  MessageSquare,
  Search,
  ShieldCheck,
  X,
} from "lucide-react";
import { api, apiUrl } from "../api";
import { useAppNotice } from "../App";
import {
  Button,
  Empty,
  PageHeader,
  Panel,
  Severity,
  Status,
  humanize,
} from "../ui";

export default function FindingsPage() {
  const client = useQueryClient();
  const notify = useAppNotice();
  const [query, setQuery] = useState("");
  const [risk, setRisk] = useState("");
  const [status, setStatus] = useState("");
  const [selected, setSelected] = useState(null);
  const [checked, setChecked] = useState([]);
  const [comment, setComment] = useState("");
  const [aiText, setAiText] = useState("");
  const findings = useQuery({
    queryKey: ["findings", query, risk, status],
    queryFn: () =>
      api(
        `/api/v1/findings?page_size=100&query=${encodeURIComponent(query)}&risk=${risk}&status=${status}`,
      ),
  });
  const detail = useQuery({
    queryKey: ["finding", selected],
    queryFn: () => api(`/api/v1/findings/${selected}`),
    enabled: Boolean(selected),
  });
  const refresh = () => {
    client.invalidateQueries({ queryKey: ["findings"] });
    client.invalidateQueries({ queryKey: ["finding"] });
    client.invalidateQueries({ queryKey: ["overview"] });
  };
  const update = useMutation({
    mutationFn: ({ id, payload }) =>
      api(`/api/v1/findings/${id}`, {
        method: "PATCH",
        body: JSON.stringify(payload),
      }),
    onSuccess: () => {
      refresh();
      notify("success", "Finding actualizado.");
    },
    onError: (error) => notify("error", error.message),
  });
  const bulk = useMutation({
    mutationFn: (nextStatus) =>
      api("/api/v1/findings", {
        method: "PATCH",
        body: JSON.stringify({ finding_ids: checked, status: nextStatus }),
      }),
    onSuccess: () => {
      setChecked([]);
      refresh();
      notify("success", "Findings actualizados en bloque.");
    },
    onError: (error) => notify("error", error.message),
  });
  const addComment = useMutation({
    mutationFn: () =>
      api(`/api/v1/findings/${selected}/comments`, {
        method: "POST",
        body: JSON.stringify({ body: comment }),
      }),
    onSuccess: () => {
      setComment("");
      client.invalidateQueries({ queryKey: ["finding", selected] });
    },
    onError: (error) => notify("error", error.message),
  });
  const explain = useMutation({
    mutationFn: () =>
      api("/ai/vulnerability-explanation", {
        method: "POST",
        body: JSON.stringify({
          title: detail.data.finding.title,
          asset: detail.data.asset?.value || detail.data.finding.endpoint,
          observed_evidence: [detail.data.finding.evidence.observed_value],
          risk_band: detail.data.finding.risk.band,
          audience: "technical",
        }),
      }),
    onSuccess: (result) => setAiText(result.explanation),
    onError: (error) => notify("error", error.message),
  });
  const toggle = (id) =>
    setChecked((items) =>
      items.includes(id) ? items.filter((item) => item !== id) : [...items, id],
    );
  return (
    <>
      <PageHeader
        title="Hallazgos"
        description="Prioriza, asigna, comenta y verifica cada señal deduplicada."
        action={
          <a
            className="secondary-button"
            href={apiUrl("/api/v1/findings-export.csv")}
          >
            <Download size={16} />
            Exportar CSV
          </a>
        }
      />
      <Panel
        title="Backlog de riesgo"
        subtitle={`${findings.data?.total || 0} findings`}
        icon={ShieldCheck}
      >
        <div className="filter-bar">
          <label className="search-field">
            <Search size={16} />
            <input
              placeholder="Buscar título o endpoint"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
            />
          </label>
          <select
            value={risk}
            onChange={(event) => setRisk(event.target.value)}
          >
            <option value="">Todo el riesgo</option>
            {["critical", "high", "medium", "low"].map((value) => (
              <option key={value}>{value}</option>
            ))}
          </select>
          <select
            value={status}
            onChange={(event) => setStatus(event.target.value)}
          >
            <option value="">Todos los estados</option>
            {[
              "open",
              "acknowledged",
              "in_progress",
              "pending_verification",
              "resolved",
              "accepted_risk",
              "false_positive",
            ].map((value) => (
              <option key={value} value={value}>
                {humanize(value)}
              </option>
            ))}
          </select>
        </div>
        {checked.length > 0 && (
          <div className="bulk-bar">
            <CheckSquare size={17} />
            <strong>{checked.length} seleccionados</strong>
            <Button variant="ghost" onClick={() => bulk.mutate("acknowledged")}>
              Reconocer
            </Button>
            <Button variant="ghost" onClick={() => bulk.mutate("in_progress")}>
              En curso
            </Button>
            <Button
              variant="ghost"
              onClick={() => bulk.mutate("false_positive")}
            >
              Falso positivo
            </Button>
          </div>
        )}
        <div className="data-table findings-table">
          <div className="table-row table-head">
            <span></span>
            <span>Riesgo</span>
            <span>Hallazgo</span>
            <span>Endpoint</span>
            <span>Estado</span>
            <span>Ocurrencias</span>
          </div>
          {findings.data?.items?.map((finding) => (
            <div
              className="table-row clickable"
              key={finding.id}
              onClick={() => setSelected(finding.id)}
            >
              <input
                type="checkbox"
                checked={checked.includes(finding.id)}
                onClick={(event) => event.stopPropagation()}
                onChange={() => toggle(finding.id)}
              />
              <div>
                <Severity value={finding.risk.band} />
                <small>{finding.risk.score}</small>
              </div>
              <div>
                <strong>{finding.title}</strong>
                <small>{finding.rule_id}</small>
              </div>
              <code>{finding.endpoint || "-"}</code>
              <Status value={finding.status} />
              <strong>{finding.occurrence_count}</strong>
            </div>
          ))}
          {!findings.data?.items?.length && (
            <Empty
              title="Sin hallazgos"
              text="Los resultados normalizados de las campañas aparecerán aquí."
            />
          )}
        </div>
      </Panel>
      {selected && (
        <aside className="drawer wide">
          <div className="drawer-header">
            <div>
              <span className="eyebrow">INVESTIGACIÓN</span>
              <h2>{detail.data?.finding?.title || "Cargando..."}</h2>
            </div>
            <button
              onClick={() => {
                setSelected(null);
                setAiText("");
              }}
            >
              <X size={19} />
            </button>
          </div>
          {detail.data && (
            <div className="drawer-content">
              <div className="finding-hero">
                <div>
                  <Severity value={detail.data.finding.risk.band} />
                  <strong>{detail.data.finding.risk.score}/100</strong>
                </div>
                <Status value={detail.data.finding.status} />
              </div>
              <label className="field">
                <span>Estado</span>
                <select
                  value={detail.data.finding.status}
                  onChange={(event) =>
                    update.mutate({
                      id: selected,
                      payload: { status: event.target.value },
                    })
                  }
                >
                  {[
                    "open",
                    "acknowledged",
                    "in_progress",
                    "pending_verification",
                    "resolved",
                    "accepted_risk",
                    "false_positive",
                  ].map((value) => (
                    <option key={value} value={value}>
                      {humanize(value)}
                    </option>
                  ))}
                </select>
              </label>
              <h3>Contexto</h3>
              <p>{detail.data.finding.description}</p>
              <div className="evidence-box">
                <span>Evidencia redacted</span>
                <code>{detail.data.finding.evidence.observed_value}</code>
                <small>Fuente: {detail.data.finding.evidence.source}</small>
              </div>
              <div className="detail-grid">
                <span>
                  <small>Activo</small>
                  <strong>{detail.data.asset?.value || "-"}</strong>
                </span>
                <span>
                  <small>Primera vez</small>
                  <strong>
                    {new Date(
                      detail.data.finding.first_seen_at,
                    ).toLocaleDateString()}
                  </strong>
                </span>
                <span>
                  <small>Última vez</small>
                  <strong>
                    {new Date(
                      detail.data.finding.last_seen_at,
                    ).toLocaleDateString()}
                  </strong>
                </span>
                <span>
                  <small>Ocurrencias</small>
                  <strong>{detail.data.finding.occurrence_count}</strong>
                </span>
              </div>
              <Button
                icon={Bot}
                variant="secondary"
                loading={explain.isPending}
                onClick={() => explain.mutate()}
              >
                Analizar con Ollama
              </Button>
              {aiText && <pre className="ai-response">{aiText}</pre>}
              <h3>Comentarios</h3>
              <div className="comment-list">
                {detail.data.comments.map((item) => (
                  <div key={item.id}>
                    <MessageSquare size={14} />
                    <span>{item.body}</span>
                    <small>{new Date(item.created_at).toLocaleString()}</small>
                  </div>
                ))}
              </div>
              <form
                className="comment-form"
                onSubmit={(event) => {
                  event.preventDefault();
                  addComment.mutate();
                }}
              >
                <input
                  placeholder="Añadir una nota de investigación"
                  value={comment}
                  onChange={(event) => setComment(event.target.value)}
                />
                <Button type="submit" variant="ghost" disabled={!comment}>
                  Añadir
                </Button>
              </form>
            </div>
          )}
        </aside>
      )}
    </>
  );
}
