import React, { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Archive, ExternalLink, Search, Server, X } from "lucide-react";
import { api } from "../api";
import { Empty, Field, PageHeader, Panel, Severity, Status } from "../ui";

export default function InventoryPage() {
  const [query, setQuery] = useState("");
  const [environment, setEnvironment] = useState("");
  const [selected, setSelected] = useState(null);
  const assets = useQuery({
    queryKey: ["assets", query, environment],
    queryFn: () =>
      api(
        `/api/v1/assets?page_size=100&query=${encodeURIComponent(query)}&environment=${environment}`,
      ),
  });
  const detail = useQuery({
    queryKey: ["asset", selected],
    queryFn: () => api(`/api/v1/assets/${selected}`),
    enabled: Boolean(selected),
  });
  return (
    <>
      <PageHeader
        title="Inventario de superficie"
        description="Activos, endpoints, tecnologías y hallazgos con trazabilidad."
      />
      <Panel
        title="Activos conocidos"
        subtitle={`${assets.data?.total || 0} activos persistentes`}
        icon={Archive}
      >
        <div className="filter-bar">
          <label className="search-field">
            <Search size={16} />
            <input
              placeholder="Buscar dominio, IP o servicio"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
            />
          </label>
          <select
            value={environment}
            onChange={(event) => setEnvironment(event.target.value)}
          >
            <option value="">Todos los entornos</option>
            <option value="dev">Dev</option>
            <option value="staging">Staging</option>
            <option value="production">Producción</option>
          </select>
        </div>
        <div className="data-table asset-table">
          <div className="table-row table-head">
            <span>Activo</span>
            <span>Entorno</span>
            <span>Criticidad</span>
            <span>Endpoints</span>
            <span>Tecnologías</span>
          </div>
          {assets.data?.items?.map((asset) => (
            <button
              className="table-row table-row-button"
              key={asset.id}
              onClick={() => setSelected(asset.id)}
            >
              <div>
                <strong>{asset.value}</strong>
                <small>{asset.owner}</small>
              </div>
              <Status value={asset.environment} />
              <Status value={asset.business_criticality} />
              <span>{asset.endpoints.length}</span>
              <div className="tag-list">
                {asset.technologies.slice(0, 3).map((tech) => (
                  <span key={tech}>{tech}</span>
                ))}
                {!asset.technologies.length && <small>Sin fingerprint</small>}
              </div>
            </button>
          ))}
          {!assets.data?.items?.length && (
            <Empty
              title="Inventario vacío"
              text="Ejecuta una campaña para descubrir y confirmar activos."
            />
          )}
        </div>
      </Panel>
      {selected && (
        <aside className="drawer">
          <div className="drawer-header">
            <div>
              <span className="eyebrow">DETALLE DE ACTIVO</span>
              <h2>{detail.data?.asset?.value || "Cargando..."}</h2>
            </div>
            <button onClick={() => setSelected(null)}>
              <X size={19} />
            </button>
          </div>
          {detail.data && (
            <div className="drawer-content">
              <div className="detail-grid">
                <span>
                  <small>Entorno</small>
                  <strong>{detail.data.asset.environment}</strong>
                </span>
                <span>
                  <small>Criticidad</small>
                  <strong>{detail.data.asset.business_criticality}</strong>
                </span>
                <span>
                  <small>Owner</small>
                  <strong>{detail.data.asset.owner}</strong>
                </span>
                <span>
                  <small>Estado</small>
                  <strong>{detail.data.asset.status}</strong>
                </span>
              </div>
              <h3>Endpoints</h3>
              <div className="stack-list">
                {detail.data.asset.endpoints.map((endpoint) => (
                  <span key={endpoint}>
                    <ExternalLink size={14} />
                    {endpoint}
                  </span>
                ))}
                {!detail.data.asset.endpoints.length && (
                  <small>Sin endpoints observados.</small>
                )}
              </div>
              <h3>Tecnologías</h3>
              <div className="tag-list">
                {detail.data.asset.technologies.map((tech) => (
                  <span key={tech}>{tech}</span>
                ))}
              </div>
              <h3>Hallazgos relacionados</h3>
              <div className="stack-list">
                {detail.data.findings.map((finding) => (
                  <article key={finding.id}>
                    <Severity value={finding.risk.band} />
                    <div>
                      <strong>{finding.title}</strong>
                      <small>{finding.status}</small>
                    </div>
                  </article>
                ))}
                {!detail.data.findings.length && <small>Sin hallazgos.</small>}
              </div>
            </div>
          )}
        </aside>
      )}
    </>
  );
}
