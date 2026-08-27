import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type Context,
  type ReactNode,
} from "react";
import type { Session } from "@pqc-dump/shared";
import { client } from "@/lib/api";

type SessionCtx = {
  sessions: Session[];
  sessionId: string | null;
  setSessionId: (id: string | null) => void;
  refreshSessions: () => Promise<void>;
  online: boolean;
  apiNote: string;
  refreshHealth: () => Promise<void>;
};

const fallback: SessionCtx = {
  sessions: [],
  sessionId: null,
  setSessionId: () => undefined,
  refreshSessions: async () => undefined,
  online: true,
  apiNote: "Connecting…",
  refreshHealth: async () => undefined,
};

/** Survive Vite HMR so Provider and consumers keep the same context object. */
const g = globalThis as typeof globalThis & {
  __pqcDumpSessionCtx?: Context<SessionCtx | null>;
};
const Ctx: Context<SessionCtx | null> =
  g.__pqcDumpSessionCtx ?? (g.__pqcDumpSessionCtx = createContext<SessionCtx | null>(null));

export function SessionProvider({ children }: { children: ReactNode }) {
  const [sessions, setSessions] = useState<Session[]>([]);
  const [sessionId, setSessionIdState] = useState<string | null>(() =>
    localStorage.getItem("pqc.activeSession"),
  );
  const [online, setOnline] = useState(true);
  const [apiNote, setApiNote] = useState("Checking local API…");
  const healthFails = useRef(0);

  const refreshHealth = useCallback(async (force = false) => {
    const h = await client.health(force);
    if (h.ok) {
      healthFails.current = 0;
      setOnline(true);
      setApiNote("Connected");
      return;
    }
    healthFails.current += 1;
    if (healthFails.current >= 3) {
      setOnline(false);
      setApiNote("Offline");
    }
  }, []);

  const refreshSessions = useCallback(async () => {
    try {
      const list = await client.sessions();
      setSessions(list);
      setSessionIdState((prev) => {
        if (prev && list.some((s) => s.id === prev)) return prev;
        const withFlows = list.find((s) => s.flow_count > 0);
        const next = withFlows?.id ?? list[0]?.id ?? null;
        if (next) localStorage.setItem("pqc.activeSession", next);
        else localStorage.removeItem("pqc.activeSession");
        return next;
      });
    } catch {
      setSessions([]);
    }
  }, []);

  const setSessionId = useCallback((id: string | null) => {
    setSessionIdState(id);
    if (id) localStorage.setItem("pqc.activeSession", id);
    else localStorage.removeItem("pqc.activeSession");
  }, []);

  useEffect(() => {
    void refreshHealth(true).then(() => refreshSessions());
    const t = window.setInterval(() => void refreshHealth(false), 15000);
    return () => window.clearInterval(t);
  }, [refreshHealth, refreshSessions]);

  const value = useMemo(
    () => ({
      sessions,
      sessionId,
      setSessionId,
      refreshSessions,
      online,
      apiNote,
      refreshHealth,
    }),
    [sessions, sessionId, setSessionId, refreshSessions, online, apiNote, refreshHealth],
  );

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useSessionScope() {
  return useContext(Ctx) ?? fallback;
}
