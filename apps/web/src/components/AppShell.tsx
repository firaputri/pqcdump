import { NavLink, Outlet } from "react-router-dom";
import {
  Activity,
  FileSearch,
  Layers,
  Radio,
  ScanSearch,
  Shield,
} from "lucide-react";
import { useSessionScope } from "@/lib/session";
import { cn } from "@/lib/utils";

const links = [
  { to: "/", label: "Live Capture", icon: Radio },
  { to: "/services", label: "Services", icon: Layers },
  { to: "/sessions", label: "Sessions", icon: Activity },
  { to: "/pcap-analyzer", label: "PCAP Analyzer", icon: FileSearch },
  { to: "/encrypt-analyzer", label: "Encrypt Analyzer", icon: ScanSearch },
];

export function AppShell() {
  const { sessions, sessionId, setSessionId, online } = useSessionScope();

  return (
    <div className="grid-fade flex min-h-full">
      <aside className="sticky top-0 flex h-screen w-60 shrink-0 flex-col border-r border-ink-600/80 bg-ink-900/80 px-3 py-5 backdrop-blur-md">
        <div className="mb-6 px-2">
          <div className="flex items-center gap-2.5">
            <div className="flex size-9 items-center justify-center rounded-lg bg-signal/15 text-signal ring-1 ring-signal/30">
              <Shield className="size-5" />
            </div>
            <div className="font-[family-name:var(--font-display)] text-lg font-bold leading-none tracking-tight">
              PQC Dump
            </div>
          </div>
        </div>

        <label className="mb-4 block px-1 text-[11px] text-mist-500">
          Session
          <select
            className="mt-1 w-full rounded-lg border border-ink-600 bg-ink-900 px-2 py-1.5 text-xs text-mist-100"
            value={sessionId ?? ""}
            onChange={(e) => setSessionId(e.target.value || null)}
          >
            {sessions.length === 0 ? <option value="">No sessions</option> : null}
            {sessions.map((s) => (
              <option key={s.id} value={s.id}>
                {s.name}
              </option>
            ))}
          </select>
        </label>

        <nav className="flex flex-1 flex-col gap-1">
          {links.map(({ to, label, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              end={to === "/"}
              className={({ isActive }) =>
                cn(
                  "flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm text-mist-300 transition",
                  isActive
                    ? "bg-ink-700 text-mist-100 shadow-[inset_0_0_0_1px_rgba(45,212,191,0.25)]"
                    : "hover:bg-ink-800 hover:text-mist-100",
                )
              }
            >
              <Icon className="size-4 opacity-80" />
              {label}
            </NavLink>
          ))}
        </nav>

        <div className="mt-auto px-2 text-[11px] text-mist-500">
          <span className="inline-flex items-center gap-2">
            <span
              className={cn("size-1.5 rounded-full", online ? "bg-signal" : "bg-warn")}
            />
            {online ? "Connected" : "Offline"}
          </span>
        </div>
      </aside>

      <main className="min-w-0 flex-1 overflow-auto p-6 lg:p-8">
        <Outlet />
      </main>
    </div>
  );
}
