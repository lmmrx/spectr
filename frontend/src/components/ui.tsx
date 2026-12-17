import type { ReactNode } from "react";
import { Button as AriaButton, type ButtonProps } from "react-aria-components";
import type { ApiError } from "../api";
import type { ScanStatus, VerificationState } from "../types";

export function Button({ variant = "secondary", className, ...props }: ButtonProps & { variant?: "primary" | "secondary" | "danger" | "ghost" }) {
  return <AriaButton {...props} className={`btn btn-${variant} ${className ?? ""}`} />;
}

export function Card({ title, children, actions }: { title?: ReactNode; children: ReactNode; actions?: ReactNode }) {
  return (
    <section className="card">
      {(title || actions) && (
        <header className="card-head">
          {title && <h2>{title}</h2>}
          {actions && <div className="card-actions">{actions}</div>}
        </header>
      )}
      {children}
    </section>
  );
}

export function PageHeader({ title, intro, actions }: { title: string; intro?: ReactNode; actions?: ReactNode }) {
  return (
    <header className="page-head">
      <div>
        <h1>{title}</h1>
        {intro && <p className="muted">{intro}</p>}
      </div>
      {actions && <div className="page-actions">{actions}</div>}
    </header>
  );
}

export function ErrorBox({ error, children }: { error?: ApiError; children?: ReactNode }) {
  if (!error && !children) return null;
  return (
    <div className="notice notice-error" role="alert">
      {error ? error.message : children}
      {error?.code && error.code !== "http_error" && <span className="code-tag">{error.code}</span>}
    </div>
  );
}

export function Notice({ tone = "info", children }: { tone?: "info" | "warn" | "demo"; children: ReactNode }) {
  return <div className={`notice notice-${tone}`}>{children}</div>;
}

export function Loading({ label = "Loading…" }: { label?: string }) {
  return (
    <p className="muted" role="status">
      {label}
    </p>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="empty">
      <p className="empty-title">{title}</p>
      {children && <div className="muted">{children}</div>}
    </div>
  );
}

const SCAN_TONE: Record<ScanStatus, string> = {
  queued: "neutral",
  running: "info",
  completed: "ok",
  cancelled: "neutral",
  timed_out: "warn",
  failed: "bad",
  interrupted: "warn",
};

export function ScanBadge({ status, complete }: { status: ScanStatus; complete?: boolean }) {
  return (
    <span className={`badge badge-${SCAN_TONE[status]}`}>
      {status.replace("_", " ")}
      {complete === false && status !== "running" && status !== "queued" ? " · incomplete" : ""}
    </span>
  );
}

const EDGE_TONE: Record<VerificationState, string> = { verified: "ok", unverified: "neutral", stale: "warn", contradicted: "bad" };

export function EdgeStateBadge({ state }: { state: VerificationState }) {
  return <span className={`badge badge-${EDGE_TONE[state]}`}>{state}</span>;
}

export function Badge({ tone = "neutral", children }: { tone?: string; children: ReactNode }) {
  return <span className={`badge badge-${tone}`}>{children}</span>;
}

export function DefList({ items }: { items: [ReactNode, ReactNode][] }) {
  return (
    <dl className="deflist">
      {items.map(([k, v], i) => (
        <div key={i}>
          <dt>{k}</dt>
          <dd>{v ?? "—"}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Mono({ children }: { children: ReactNode }) {
  return <code className="mono">{children}</code>;
}
