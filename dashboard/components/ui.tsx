"use client";

import clsx from "clsx";
import { ButtonHTMLAttributes, ReactNode } from "react";
import { Action, fmtScore } from "@/lib/api";

export function PageHeader({
  title,
  subtitle,
  actions,
}: {
  title: string;
  subtitle?: string;
  actions?: ReactNode;
}) {
  return (
    <div className="mb-5 flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-slate-50 sm:text-2xl">{title}</h1>
        {subtitle && <p className="mt-1 max-w-3xl text-sm text-slate-400">{subtitle}</p>}
      </div>
      {actions && <div className="flex items-center gap-2">{actions}</div>}
    </div>
  );
}

export function Card({
  title,
  subtitle,
  right,
  children,
  className,
}: {
  title?: string;
  subtitle?: string;
  right?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={clsx("card p-4", className)}>
      {(title || right) && (
        <div className="mb-3 flex items-start justify-between gap-3">
          <div>
            {title && <h2 className="text-sm font-semibold text-slate-200">{title}</h2>}
            {subtitle && <p className="mt-0.5 text-xs text-slate-500">{subtitle}</p>}
          </div>
          {right}
        </div>
      )}
      {children}
    </section>
  );
}

const ACTION_STYLES: Record<string, string> = {
  allow: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/30",
  block: "bg-rose-500/15 text-rose-300 ring-rose-500/30",
  redact: "bg-amber-500/15 text-amber-300 ring-amber-500/30",
  ask: "bg-violet-500/15 text-violet-300 ring-violet-500/30",
};

export function ActionBadge({ action }: { action?: Action | string | null }) {
  const key = action || "none";
  return (
    <span
      className={clsx(
        "inline-flex items-center rounded-full px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ring-1",
        ACTION_STYLES[key] || "bg-slate-700/40 text-slate-300 ring-slate-600/40",
      )}
    >
      {key}
    </span>
  );
}

export function ScoreBar({ score, color }: { score: number; color?: string }) {
  const pct = Math.max(0, Math.min(1, score)) * 100;
  const hue = color || (score >= 0.5 ? "bg-rose-400" : score >= 0.25 ? "bg-amber-400" : "bg-emerald-400");
  return (
    <div className="flex min-w-[90px] items-center gap-2">
      <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-slate-800">
        <div className={clsx("h-full rounded-full", hue)} style={{ width: `${pct}%` }} />
      </div>
      <span className="mono w-9 text-right text-[11px] text-slate-300">{fmtScore(score, 2)}</span>
    </div>
  );
}

export function ErrorBox({ message }: { message: string | null }) {
  if (!message) return null;
  return (
    <div className="mb-4 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-sm text-rose-200">
      {message}
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="rounded-lg border border-dashed border-slate-800 px-4 py-8 text-center text-sm text-slate-500">{children}</div>;
}

export function Button({
  children,
  onClick,
  disabled,
  variant = "primary",
  type = "button",
  className,
  ...rest
}: {
  children: ReactNode;
  onClick?: () => void;
  disabled?: boolean;
  variant?: "primary" | "ghost" | "danger" | "subtle";
  type?: "button" | "submit";
  className?: string;
} & Omit<ButtonHTMLAttributes<HTMLButtonElement>, "children" | "onClick" | "disabled" | "type" | "className">) {
  const styles = {
    primary: "bg-cyan-500 text-slate-950 hover:bg-cyan-400",
    ghost: "border border-slate-700 text-slate-200 hover:bg-slate-800",
    danger: "bg-rose-500/90 text-white hover:bg-rose-500",
    subtle: "bg-slate-800 text-slate-200 hover:bg-slate-700",
  }[variant];
  return (
    <button
      type={type}
      onClick={onClick}
      disabled={disabled}
      className={clsx(
        "inline-flex items-center justify-center rounded-lg px-3 py-1.5 text-sm font-medium transition disabled:cursor-not-allowed disabled:opacity-50",
        styles,
        className,
      )}
      {...rest}
    >
      {children}
    </button>
  );
}
