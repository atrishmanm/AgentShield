"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import clsx from "clsx";
import { ReactNode, useEffect, useState } from "react";
import { api, Health } from "@/lib/api";

const NAV_GROUPS = [
  {
    label: "Run",
    items: [
      { href: "/", label: "Try to hack it", icon: "⚔" },
      { href: "/run", label: "Task Runner", icon: "▶" },
      { href: "/monitor", label: "Live Monitor", icon: "◉" },
    ],
  },
  {
    label: "Investigate",
    items: [
      { href: "/incidents", label: "Incidents", icon: "⚑" },
      { href: "/lineage", label: "Lineage View", icon: "◈" },
      { href: "/forensics", label: "Forensics", icon: "⌕" },
      { href: "/replay", label: "Replay Theater", icon: "▷" },
    ],
  },
  {
    label: "Evaluate",
    items: [
      { href: "/arena", label: "Arena", icon: "◫" },
      { href: "/lab", label: "ModelGuard Lab", icon: "⚗" },
      { href: "/demo", label: "Demo Routing · Simulated", icon: "⇄" },
    ],
  },
  {
    label: "Configure",
    items: [
      { href: "/start", label: "Get Started", icon: "➜" },
      { href: "/policies", label: "Policy Lab", icon: "☰" },
      { href: "/settings", label: "Settings", icon: "⚙" },
    ],
  },
];

const NAV = NAV_GROUPS.flatMap((group) => group.items);

export default function Shell({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const [health, setHealth] = useState<Health | null>(null);
  const [offline, setOffline] = useState(false);

  useEffect(() => {
    let active = true;
    const load = async () => {
      try {
        const h = await api.health();
        if (active) {
          setHealth(h);
          setOffline(false);
        }
      } catch {
        if (active) setOffline(true);
      }
    };
    void load();
    const timer = setInterval(load, 10_000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, []);

  return (
    <div className="min-h-screen bg-[#080b12] text-slate-100">
      <div className="mx-auto flex min-h-screen max-w-[1600px]">
        <aside className="hidden w-60 shrink-0 border-r border-slate-800/70 bg-[#0a0f1a]/90 px-4 py-6 lg:flex lg:flex-col">
          <Link href="/" className="mb-8 flex items-center gap-3 px-2">
            <span className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-400 to-indigo-500 text-lg font-black text-slate-950">
              A
            </span>
            <div>
              <div className="text-base font-semibold tracking-tight">AgentShield</div>
              <div className="text-[11px] uppercase tracking-widest text-slate-500">ModelGuard Console</div>
            </div>
          </Link>
          <nav className="flex flex-col gap-4">
            {NAV_GROUPS.map((group) => (
              <div key={group.label}>
                <div className="mb-1 px-3 text-[10px] font-semibold uppercase tracking-[0.18em] text-slate-600">
                  {group.label}
                </div>
                <div className="flex flex-col gap-1">
                  {group.items.map((item) => {
                    const active =
                      item.href === "/"
                        ? pathname === "/"
                        : pathname === item.href || pathname.startsWith(`${item.href}/`);
                    return (
                      <Link
                        key={item.href}
                        href={item.href}
                        className={clsx(
                          "flex items-center gap-3 rounded-lg px-3 py-2 text-sm transition",
                          active
                            ? "bg-cyan-500/15 text-cyan-200 ring-1 ring-cyan-500/30"
                            : "text-slate-400 hover:bg-slate-800/60 hover:text-slate-100",
                        )}
                      >
                        <span className="w-4 text-center text-xs">{item.icon}</span>
                        {item.label}
                      </Link>
                    );
                  })}
                </div>
              </div>
            ))}
          </nav>
          <div className="mt-auto rounded-xl border border-slate-800 p-3 text-xs">
            <div className="mb-1 flex items-center gap-2">
              <span
                className={clsx(
                  "h-2 w-2 rounded-full",
                  offline ? "bg-rose-500" : "bg-emerald-400 animate-pulse",
                )}
              />
              <span className={offline ? "text-rose-300" : "text-emerald-300"}>
                {offline ? "API offline" : "API connected"}
              </span>
            </div>
            {health && (
              <div className="space-y-0.5 text-slate-400">
                <div>v{health.version} · {health.mode}</div>
                <div>model {health.ml_model_version}</div>
                <div className="truncate">{health.policy || "no policy"}</div>
                {health.llm?.providers?.length ? (
                  <div className="truncate text-slate-500">
                    llm {health.llm.providers.map((p) => p.model).filter(Boolean)[0] || health.llm.preferred}
                    {health.llm.providers.length > 1 ? ` +${health.llm.providers.length - 1}` : ""}
                  </div>
                ) : null}
              </div>
            )}
          </div>
        </aside>

        <div className="min-w-0 flex-1">
          <header className="flex items-center justify-between border-b border-slate-800/70 bg-[#080b12]/80 px-5 py-3 backdrop-blur lg:hidden">
            <Link href="/" className="font-semibold">AgentShield</Link>
            <nav className="flex gap-3 overflow-x-auto text-xs">
              {NAV.map((item) => (
                <Link key={item.href} href={item.href} className="text-slate-300">
                  {item.label.replace("ModelGuard ", "")}
                </Link>
              ))}
            </nav>
          </header>
          <main className="px-4 py-5 sm:px-6 lg:px-8">{children}</main>
        </div>
      </div>
    </div>
  );
}
