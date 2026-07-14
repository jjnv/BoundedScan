import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  DatabaseZap,
  Plus,
  RefreshCw,
  ShieldCheck,
  Users,
} from "lucide-react";
import { api } from "../api";
import { useAppNotice } from "../App";
import { Button, Empty, Field, PageHeader, Panel, Select, Status } from "../ui";

export default function AdminPage({ session }) {
  const notify = useAppNotice();
  const client = useQueryClient();
  const canAdmin = session.user.role === "admin";
  const canAudit = ["admin", "reviewer"].includes(session.user.role);
  const users = useQuery({
    queryKey: ["users"],
    queryFn: () => api("/api/v1/users"),
    enabled: canAdmin,
  });
  const audit = useQuery({
    queryKey: ["audit"],
    queryFn: () => api("/api/v1/audit?page_size=100"),
    enabled: canAudit,
  });
  const intel = useQuery({
    queryKey: ["intel"],
    queryFn: () => api("/api/v1/intelligence"),
  });
  const [form, setForm] = useState({
    email: "analyst@boundedscan.local",
    display_name: "Security Analyst",
    role: "operator",
    password: "change-this-password",
  });
  const create = useMutation({
    mutationFn: () =>
      api("/api/v1/users", { method: "POST", body: JSON.stringify(form) }),
    onSuccess: () => {
      client.invalidateQueries({ queryKey: ["users"] });
      notify("success", "Usuario local creado.");
    },
    onError: (error) => notify("error", error.message),
  });
  const sync = useMutation({
    mutationFn: () => api("/api/v1/intelligence/sync", { method: "POST" }),
    onSuccess: (result) => {
      client.invalidateQueries({ queryKey: ["intel"] });
      notify("success", `Inteligencia actualizada: ${result.cves} CVEs.`);
    },
    onError: (error) => notify("error", error.message),
  });
  return (
    <>
      <PageHeader
        title="Administración"
        description="Usuarios, inteligencia, auditoría y estado operativo."
      />
      <section className="admin-grid">
        {canAdmin && (
          <Panel
            title="Usuarios locales"
            subtitle="Sin registro público"
            icon={Users}
          >
            <form
              onSubmit={(event) => {
                event.preventDefault();
                create.mutate();
              }}
            >
              <Field
                label="Nombre"
                value={form.display_name}
                onChange={(display_name) => setForm({ ...form, display_name })}
              />
              <Field
                label="Email"
                type="email"
                value={form.email}
                onChange={(email) => setForm({ ...form, email })}
              />
              <Select
                label="Rol"
                value={form.role}
                onChange={(role) => setForm({ ...form, role })}
                options={[
                  ["admin", "Admin"],
                  ["operator", "Operador"],
                  ["reviewer", "Revisor"],
                ]}
              />
              <Field
                label="Contraseña inicial"
                type="password"
                value={form.password}
                onChange={(password) => setForm({ ...form, password })}
              />
              <Button type="submit" icon={Plus} loading={create.isPending}>
                Crear usuario
              </Button>
            </form>
            <div className="user-list">
              {users.data?.map((user) => (
                <article key={user.id}>
                  <span className="avatar">
                    {user.display_name.slice(0, 2).toUpperCase()}
                  </span>
                  <div>
                    <strong>{user.display_name}</strong>
                    <small>{user.email}</small>
                  </div>
                  <Status value={user.role} />
                </article>
              ))}
            </div>
          </Panel>
        )}
        <Panel
          title="Inteligencia"
          subtitle="NVD, FIRST EPSS y CISA KEV"
          icon={DatabaseZap}
          action={
            <Button
              icon={RefreshCw}
              variant="ghost"
              loading={sync.isPending}
              onClick={() => sync.mutate()}
            >
              Sincronizar
            </Button>
          }
        >
          <div className="intel-state">
            <strong>{intel.data?.records?.length || 0}</strong>
            <span>registros cacheados</span>
            <Status value={intel.data?.offline ? "offline" : "online"} />
          </div>
          <p className="muted">
            Solo se enriquecen CVEs presentes en findings confirmados. Las
            inferencias de tecnología no crean vulnerabilidades por sí solas.
          </p>
        </Panel>
      </section>
      {canAudit && (
        <Panel
          title="Auditoría"
          subtitle="Acciones sensibles ordenadas por fecha"
          icon={Activity}
          className="table-panel"
        >
          <div className="data-table audit-table">
            <div className="table-row table-head">
              <span>Fecha</span>
              <span>Actor</span>
              <span>Acción</span>
              <span>Entidad</span>
            </div>
            {audit.data?.items?.map((event) => (
              <div className="table-row" key={event.id}>
                <span>{new Date(event.created_at).toLocaleString()}</span>
                <strong>{event.actor}</strong>
                <code>{event.action}</code>
                <span>
                  {event.entity_type} · {event.entity_id.slice(0, 8)}
                </span>
              </div>
            ))}
            {!audit.data?.items?.length && (
              <Empty
                title="Sin eventos"
                text="Las operaciones sensibles aparecerán aquí."
              />
            )}
          </div>
        </Panel>
      )}
    </>
  );
}
