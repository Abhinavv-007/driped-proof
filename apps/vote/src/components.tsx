import { AnimatePresence, motion, useReducedMotion } from "motion/react";
import { Link, Outlet, useLocation } from "react-router";
import { useTheme } from "./state";
import type { InputHTMLAttributes, ReactNode, SelectHTMLAttributes } from "react";

export function Mark({ small = false }: { small?: boolean }) {
  return (
    <span className={`brand-mark${small ? " brand-mark-small" : ""}`} aria-hidden="true">
      <svg viewBox="0 0 34 34" fill="none">
        <path d="M17 2.8 30.4 10.5v13L17 31.2 3.6 23.5v-13L17 2.8Z" />
        <path d="m10.3 13.2 6.7-3.9 6.7 3.9v7.6L17 24.7l-6.7-3.9v-7.6Z" />
        <circle cx="17" cy="17" r="2.1" />
      </svg>
    </span>
  );
}

function ThemeToggle() {
  const { theme, toggle } = useTheme();
  return (
    <button
      className="theme-toggle"
      type="button"
      aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} mode`}
      onClick={toggle}
    >
      <span aria-hidden="true">{theme === "dark" ? "☼" : "◐"}</span>
      <span className="theme-toggle-label">{theme === "dark" ? "Dark" : "Light"}</span>
    </button>
  );
}

function PageTransition({ children }: { children: ReactNode }) {
  const location = useLocation();
  const reduce = useReducedMotion();
  return (
    <AnimatePresence mode="wait" initial={false}>
      <motion.div
        key={location.pathname}
        className="route-surface"
        initial={reduce ? false : { opacity: 0, y: 8 }}
        animate={{ opacity: 1, y: 0 }}
        exit={reduce ? undefined : { opacity: 0, y: -5 }}
        transition={{ duration: reduce ? 0 : 0.22, ease: "easeOut" }}
      >
        {children}
      </motion.div>
    </AnimatePresence>
  );
}

export function SiteFrame() {
  const location = useLocation();
  const isHome = location.pathname === "/";
  return (
    <div className="page-shell">
      <header className="site-header">
        <Link to="/" className="wordmark" aria-label="Glass Ballot home">
          <Mark />
          <span className="wordmark-copy">
            <span className="wordmark-name">glass ballot</span>
            <span className="wordmark-caption">by driped</span>
          </span>
        </Link>
        <nav className="header-nav" aria-label="Main navigation">
          <Link className={isHome ? "nav-link active" : "nav-link"} to="/">
            The idea
          </Link>
          <Link className="nav-link" to="/organize">
            Organize
          </Link>
          <a
            className="nav-link nav-spec"
            href="https://github.com/Abhinavv-007/driped-proof/tree/main/spec"
          >
            Protocol
          </a>
          <ThemeToggle />
        </nav>
      </header>
      <PageTransition>
        <Outlet />
      </PageTransition>
      <footer className="site-footer">
        <span className="footer-brand">
          <Mark small /> DRIPED PROOF
        </span>
        <span>Private by design. Publicly verifiable.</span>
        <a href="https://github.com/Abhinavv-007/driped-proof">Open protocol ↗</a>
      </footer>
    </div>
  );
}

export function Button({
  children,
  className = "",
  variant = "primary",
  type = "button",
  disabled,
  onClick
}: {
  children: ReactNode;
  className?: string;
  variant?: "primary" | "secondary" | "quiet" | "danger";
  type?: "button" | "submit";
  disabled?: boolean;
  onClick?: () => void;
}) {
  return (
    <button
      className={`button button-${variant} ${className}`}
      type={type}
      disabled={disabled}
      onClick={onClick}
    >
      {children}
    </button>
  );
}

export function Panel({ children, className = "" }: { children: ReactNode; className?: string }) {
  return <section className={`glass-panel panel ${className}`}>{children}</section>;
}

export function Eyebrow({ children }: { children: ReactNode }) {
  return <p className="eyebrow">{children}</p>;
}

export function PageTitle({
  eyebrow,
  title,
  children
}: {
  eyebrow: string;
  title: string;
  children?: ReactNode;
}) {
  return (
    <div className="page-title">
      <Eyebrow>{eyebrow}</Eyebrow>
      <h1 className="display">{title}</h1>
      {children === undefined ? null : <p className="page-deck">{children}</p>}
    </div>
  );
}

export function StatusPill({
  children,
  tone = "neutral"
}: {
  children: ReactNode;
  tone?: "neutral" | "success" | "warning" | "danger" | "blue";
}) {
  return <span className={`status-pill tone-${tone}`}>{children}</span>;
}

export function Notice({
  children,
  tone = "info",
  title
}: {
  children: ReactNode;
  tone?: "info" | "success" | "warning" | "danger";
  title?: string;
}) {
  return (
    <div className={`notice notice-${tone}`} role={tone === "danger" ? "alert" : "status"}>
      <span className="notice-dot" aria-hidden="true" />
      <div>
        {title === undefined ? null : <strong>{title}</strong>}
        <div>{children}</div>
      </div>
    </div>
  );
}

export function CopyField({
  label,
  value,
  onCopy
}: {
  label: string;
  value: string;
  onCopy(value: string): void;
}) {
  return (
    <div className="copy-field">
      <span className="copy-label">{label}</span>
      <code>{value}</code>
      <Button variant="quiet" className="copy-button" onClick={() => onCopy(value)}>
        Copy
      </Button>
    </div>
  );
}

export function Metric({ label, value, note }: { label: string; value: ReactNode; note?: string }) {
  return (
    <div className="metric">
      <span className="metric-label">{label}</span>
      <strong>{value}</strong>
      {note === undefined ? null : <span className="metric-note">{note}</span>}
    </div>
  );
}

export function Field({
  label,
  hint,
  ...props
}: InputHTMLAttributes<HTMLInputElement> & { label: string; hint?: string }) {
  return (
    <label className="field">
      <span>{label}</span>
      <input {...props} />
      {hint === undefined ? null : <small>{hint}</small>}
    </label>
  );
}

export function SelectField({
  label,
  children,
  ...props
}: SelectHTMLAttributes<HTMLSelectElement> & { label: string; children: ReactNode }) {
  return (
    <label className="field">
      <span>{label}</span>
      <select {...props}>{children}</select>
    </label>
  );
}
