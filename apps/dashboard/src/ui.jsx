import React from "react";
import {
  AlertTriangle,
  CheckCircle2,
  LoaderCircle,
  ScanSearch,
} from "lucide-react";

export function Panel({
  title,
  subtitle,
  icon: Icon,
  action,
  className = "",
  children,
}) {
  return (
    <section className={`panel ${className}`}>
      <div className="panel-heading">
        <div className="panel-title">
          {Icon && (
            <span>
              <Icon size={18} />
            </span>
          )}
          <div>
            <h2>{title}</h2>
            {subtitle && <p>{subtitle}</p>}
          </div>
        </div>
        {action}
      </div>
      {children}
    </section>
  );
}

export function PageHeader({
  eyebrow = "CONTROL AUTORIZADO",
  title,
  description,
  action,
}) {
  return (
    <header className="page-header">
      <div>
        <span className="eyebrow">{eyebrow}</span>
        <h1>{title}</h1>
        {description && <p>{description}</p>}
      </div>
      {action}
    </header>
  );
}

export function Metric({ icon: Icon, label, value, tone = "green", delta }) {
  return (
    <div className="metric">
      <span className={`metric-icon ${tone}`}>
        <Icon size={19} />
      </span>
      <div>
        <strong>{value}</strong>
        <span>{label}</span>
        {delta && <small>{delta}</small>}
      </div>
    </div>
  );
}

export function Status({ value }) {
  return <span className={`status ${value}`}>{humanize(value)}</span>;
}
export function Severity({ value }) {
  return <span className={`severity ${value}`}>{value}</span>;
}

export function Empty({ title, text, action }) {
  return (
    <div className="empty-state">
      <ScanSearch size={23} />
      <strong>{title}</strong>
      <span>{text}</span>
      {action}
    </div>
  );
}

export function Notice({ type = "success", children }) {
  return (
    <div
      className={`notice ${type}`}
      role={type === "error" ? "alert" : "status"}
      aria-live="polite"
    >
      {type === "error" ? (
        <AlertTriangle size={18} />
      ) : (
        <CheckCircle2 size={18} />
      )}
      <span>{children}</span>
    </div>
  );
}

export function Field({
  label,
  value,
  onChange,
  type = "text",
  placeholder,
  min,
  max,
  required = true,
}) {
  return (
    <label className="field">
      <span>{label}</span>
      <input
        required={required}
        type={type}
        value={value}
        min={min}
        max={max}
        placeholder={placeholder}
        onChange={(event) => onChange(event.target.value)}
      />
    </label>
  );
}

export function Select({
  label,
  value,
  onChange,
  options,
  placeholder,
  required = true,
}) {
  return (
    <label className="field">
      <span>{label}</span>
      <select
        required={required}
        value={value}
        onChange={(event) => onChange(event.target.value)}
      >
        {placeholder && <option value="">{placeholder}</option>}
        {options.map(([key, text]) => (
          <option key={key} value={key}>
            {text}
          </option>
        ))}
      </select>
    </label>
  );
}

export function Button({
  children,
  icon: Icon,
  variant = "primary",
  loading = false,
  ...props
}) {
  return (
    <button
      className={`${variant}-button`}
      disabled={loading || props.disabled}
      {...props}
    >
      {loading ? (
        <LoaderCircle size={16} className="spin" />
      ) : (
        Icon && <Icon size={16} />
      )}
      {children}
    </button>
  );
}

export function Progress({ value }) {
  const normalized = Math.max(0, Math.min(100, value));
  return (
    <div
      className="progress-track"
      role="progressbar"
      aria-valuemin="0"
      aria-valuemax="100"
      aria-valuenow={Math.round(normalized)}
    >
      <span style={{ width: `${normalized}%` }} />
    </div>
  );
}

export function humanize(value = "") {
  const map = {
    web_baseline: "Baseline web",
    web_deep_non_destructive: "Web profunda",
    pentest_lab_aggressive: "Pentest acotado",
    pending_verification: "Pendiente de verificar",
    accepted_risk: "Riesgo aceptado",
    false_positive: "Falso positivo",
    in_progress: "En curso",
  };
  return map[value] || String(value).replaceAll("_", " ");
}
