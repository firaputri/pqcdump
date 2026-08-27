import type {
  Alert,
  BaselinePolicy,
  CbomEntry,
  CryptoIntelligenceResult,
  EncryptAnalyzerReport,
  EncryptionStrengthReport,
  Flow,
  Gateway,
  HandshakeEvent,
  KeyTrialReport,
  PacketView,
  QuantumReadiness,
  ServiceSummary,
  Session,
  SessionStrengthSummary,
  ActivityLog,
} from "@pqc-dump/shared";

/** Prefer same-origin in LAN/browser access so Vite can proxy `/api` reliably. */
function isLoopbackHost(host: string): boolean {
  return (
    host === "127.0.0.1" ||
    host === "localhost" ||
    host === "::1" ||
    host === "[::1]"
  );
}

function sameOriginBase(): string {
  if (typeof window === "undefined") return "http://127.0.0.1:5173";
  return window.location.origin.replace(/\/$/, "");
}

function resolveApiBase(): string {
  const configured = import.meta.env.VITE_API_BASE?.trim();
  if (typeof window !== "undefined") {
    const browserHost = window.location.hostname;
    if (configured) {
      try {
        const url = new URL(configured);
        if (isLoopbackHost(url.hostname) && !isLoopbackHost(browserHost)) {
          return sameOriginBase();
        }
      } catch {
        /* ignore malformed env and fall through */
      }
      return configured;
    }
    return sameOriginBase();
  }
  return configured || "http://127.0.0.1:8787";
}
const API_BASE = resolveApiBase();

/** Capture NIC as returned by `/api/interfaces`. */
export type CaptureInterface = {
  name: string;
  description: string;
  is_loopback: boolean;
  recommended?: boolean;
  addresses?: string[];
};

/** Summary from `/api/pcap/import`. */
export type PcapImportSummary = {
  filename: string;
  packet_count: number;
  flow_count: number;
  pqc: number;
  hybrid: number;
  classical: number;
  unencrypted: number;
  unknown: number;
};

type Health = { ok: boolean; demo: boolean; platform_note: string };

function apiToken(): string {
  const token = import.meta.env.VITE_API_TOKEN?.trim();
  if (!token) {
    throw new ApiError(
      "VITE_API_TOKEN is not set — add it to apps/web/.env (see .env.example)",
    );
  }
  return token;
}

let apiOnline: boolean | null = null;
let healthCache: Health | null = null;
let healthProbe: Promise<Health> | null = null;

export class ApiError extends Error {
  status?: number;
  constructor(message: string, status?: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

async function probeHealth(force = false): Promise<Health> {
  if (!force && healthCache && apiOnline === true) return healthCache;
  if (healthProbe) return healthProbe;

  healthProbe = (async () => {
    try {
      const res = await fetch(`${API_BASE}/api/health`, {
        headers: { Accept: "application/json" },
        signal: AbortSignal.timeout(5000),
      });
      if (!res.ok) throw new ApiError(`health ${res.status}`, res.status);
      const data = (await res.json()) as Health;
      apiOnline = true;
      healthCache = data;
      return data;
    } catch (e) {
      apiOnline = false;
      healthCache = {
        ok: false,
        demo: false,
        platform_note:
          e instanceof Error
            ? `API offline (${e.message}). Start scripts/run-server.bat`
            : "API offline. Start scripts/run-server.bat",
      };
      return healthCache;
    } finally {
      healthProbe = null;
    }
  })();

  return healthProbe;
}

async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      Authorization: `Bearer ${apiToken()}`,
      "Content-Type": "application/json",
      ...(init?.headers ?? {}),
    },
    signal: init?.signal ?? AbortSignal.timeout(20000),
  });
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const body = await res.text();
      if (body) detail = body;
    } catch {
      /* ignore */
    }
    if (res.status === 401) {
      apiOnline = false;
      throw new ApiError("unauthorized — check VITE_API_TOKEN / PQC_DUMP_TOKEN", 401);
    }
    throw new ApiError(`${res.status}: ${detail}`, res.status);
  }
  const ct = res.headers.get("content-type") ?? "";
  if (ct.includes("application/json")) {
    return res.json() as Promise<T>;
  }
  return res.text() as unknown as T;
}

function qSession(sessionId?: string | null) {
  return sessionId ? `?session_id=${encodeURIComponent(sessionId)}` : "";
}

export const client = {
  get token() {
    return apiToken();
  },
  apiBase: API_BASE,
  isOnline: () => apiOnline === true,
  async health(force = false) {
    return probeHealth(force);
  },
  async interfaces() {
    const r = await api<{ interfaces: CaptureInterface[] }>("/api/interfaces");
    return r.interfaces;
  },
  async gateways() {
    return api<{
      mode: string;
      visibility_note: string;
      gateways: Gateway[];
    }>("/api/gateways");
  },
  async startCapture(
    interfaceName: string,
    bpf?: string,
    name?: string,
    gatewayId?: string,
  ) {
    return api<{ session: Session }>("/api/capture/start", {
      method: "POST",
      body: JSON.stringify({
        interface: interfaceName || undefined,
        bpf_filter: bpf || null,
        name: name || undefined,
        gateway_id: gatewayId || undefined,
      }),
    });
  },
  async stopCapture() {
    return api<{ ok: boolean }>("/api/capture/stop", { method: "POST" });
  },
  async importPcap(
    file: File,
    name?: string,
  ): Promise<{
    session: Session;
    flows: Flow[];
    summary: PcapImportSummary;
  }> {
    const form = new FormData();
    form.append("file", file, file.name);
    if (name?.trim()) form.append("name", name.trim());
    const res = await fetch(`${API_BASE}/api/pcap/import`, {
      method: "POST",
      headers: { Authorization: `Bearer ${apiToken()}` },
      body: form,
      signal: AbortSignal.timeout(15 * 60 * 1000),
    });
    if (!res.ok) {
      let detail = res.statusText;
      try {
        const body = await res.text();
        if (body) detail = body;
      } catch {
        /* ignore */
      }
      throw new ApiError(`${res.status}: ${detail}`, res.status);
    }
    return res.json();
  },
  async sessions(): Promise<Session[]> {
    const r = await api<{ sessions: Session[] }>("/api/sessions");
    return r.sessions;
  },
  async renameSession(id: string, name: string): Promise<Session> {
    const r = await api<{ session: Session }>(`/api/sessions/${id}`, {
      method: "PUT",
      body: JSON.stringify({ name }),
    });
    return r.session;
  },
  async flows(sessionId?: string | null): Promise<Flow[]> {
    const r = await api<{ flows: Flow[] }>(`/api/flows${qSession(sessionId)}`);
    return r.flows;
  },
  async flow(id: string): Promise<Flow | null> {
    const r = await api<{ flow: Flow | null }>(`/api/flows/${id}`);
    return r.flow;
  },
  async handshake(id: string, fromPcap = false): Promise<HandshakeEvent[]> {
    const q = fromPcap ? "?from_pcap=true" : "";
    const r = await api<{ handshake: HandshakeEvent[] }>(`/api/flows/${id}/handshake${q}`);
    return r.handshake;
  },
  async flowStrength(id: string): Promise<EncryptionStrengthReport> {
    const r = await api<{ strength: EncryptionStrengthReport }>(`/api/flows/${id}/strength`);
    return r.strength;
  },
  async sessionStrength(sessionId?: string | null): Promise<SessionStrengthSummary> {
    const r = await api<{ strength: SessionStrengthSummary }>(
      `/api/migration/strength${qSession(sessionId)}`,
    );
    return r.strength;
  },
  async flowPackets(id: string, limit = 120): Promise<PacketView[]> {
    const r = await api<{ packets: PacketView[] }>(`/api/flows/${id}/packets?limit=${limit}`);
    return r.packets;
  },
  async flowPacket(id: string, num: number, verbose = true): Promise<PacketView | null> {
    const q = verbose ? "?verbose=true" : "";
    const r = await api<{ packet: PacketView | null }>(`/api/flows/${id}/packets/${num}${q}`);
    return r.packet;
  },
  async flowKeyTrial(id: string): Promise<KeyTrialReport> {
    const r = await api<{ key_trial: KeyTrialReport }>(`/api/flows/${id}/key-trial`);
    return r.key_trial;
  },
  async flowCryptoIntel(id: string): Promise<CryptoIntelligenceResult> {
    const r = await api<{ crypto_intelligence: CryptoIntelligenceResult }>(
      `/api/flows/${id}/crypto-intel`,
    );
    return r.crypto_intelligence;
  },
  async cryptoIntelKnowledge() {
    return api<{
      enabled: boolean;
      engine_version: string;
      knowledge_base_version: string;
      policy: string;
      decryption: string;
    }>("/api/crypto-intel/knowledge");
  },
  async activityLogs(limit = 250): Promise<ActivityLog[]> {
    const r = await api<{ logs: ActivityLog[] }>(`/api/logs?limit=${limit}`);
    return r.logs;
  },
  async sessionPackets(sessionId: string, limit = 200): Promise<PacketView[]> {
    const r = await api<{ packets: PacketView[] }>(
      `/api/sessions/${sessionId}/packets?limit=${limit}`,
    );
    return r.packets;
  },
  async sessionPlaintext(sessionId: string, limit = 60): Promise<PacketView[]> {
    const r = await api<{ packets: PacketView[] }>(
      `/api/sessions/${sessionId}/plaintext?limit=${limit}`,
    );
    return r.packets;
  },
  async services(sessionId?: string | null): Promise<ServiceSummary[]> {
    const r = await api<{ services: ServiceSummary[] }>(`/api/services${qSession(sessionId)}`);
    return r.services;
  },
  async cryptoMap(sessionId?: string | null) {
    return api<{
      nodes: { id: string; label: string; class: string; risk: number }[];
      edges: {
        source: string;
        target: string;
        class: string;
        protocol: string;
        packets: number;
      }[];
    }>(`/api/crypto-map${qSession(sessionId)}`);
  },
  async readiness(sessionId?: string | null): Promise<QuantumReadiness> {
    const r = await api<{ readiness: QuantumReadiness }>(
      `/api/migration/readiness${qSession(sessionId)}`,
    );
    return r.readiness;
  },
  async cbom(sessionId?: string | null): Promise<CbomEntry[]> {
    const r = await api<{ cbom: CbomEntry[] }>(`/api/migration/cbom${qSession(sessionId)}`);
    return r.cbom;
  },
  async encryptAnalyzer(sessionId?: string | null): Promise<EncryptAnalyzerReport> {
    const r = await api<{ analyzer: EncryptAnalyzerReport }>(
      `/api/encrypt-analyzer${qSession(sessionId)}`,
    );
    return r.analyzer;
  },
  async encryptAnalyzerCycloneDx(sessionId?: string | null): Promise<Record<string, unknown>> {
    return api<Record<string, unknown>>(`/api/encrypt-analyzer/cyclonedx${qSession(sessionId)}`);
  },
  async alerts(sessionId?: string | null): Promise<Alert[]> {
    const r = await api<{ alerts: Alert[] }>(`/api/alerts${qSession(sessionId)}`);
    return r.alerts;
  },
  async policy(): Promise<BaselinePolicy> {
    const r = await api<{ policy: BaselinePolicy }>("/api/policy");
    return r.policy;
  },
  async savePolicy(policy: BaselinePolicy) {
    return api<{ policy: BaselinePolicy }>("/api/policy", {
      method: "PUT",
      body: JSON.stringify(policy),
    });
  },
  async report(format: "json" | "csv" | "html" | "pdf", sessionId?: string | null) {
    const res = await fetch(`${API_BASE}/api/reports`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${apiToken()}`,
        "Content-Type": "application/json",
        Accept: "*/*",
      },
      body: JSON.stringify({
        format,
        session_id: sessionId || undefined,
        title: "PQC Dump Report",
      }),
      signal: AbortSignal.timeout(30000),
    });
    if (!res.ok) {
      const detail = await res.text().catch(() => res.statusText);
      throw new ApiError(`${res.status}: ${detail}`, res.status);
    }
    const contentType = res.headers.get("content-type") ?? "application/octet-stream";
    if (format === "pdf") {
      const bytes = await res.arrayBuffer();
      return {
        text: "",
        bytes,
        contentType,
        filename: "pqc-dump-report.pdf",
        format,
      };
    }
    const text = await res.text();
    const filename =
      format === "json"
        ? "pqc-dump-report.json"
        : format === "csv"
          ? "pqc-dump-report.csv"
          : "pqc-dump-report.html";
    return { text, bytes: undefined as ArrayBuffer | undefined, contentType, filename, format };
  },
  liveSocket(
    onMessage: (data: unknown) => void,
    onError?: (err: Event) => void,
    onOpen?: () => void,
  ) {
    const base = (API_BASE || "http://127.0.0.1:8787").replace(/\/$/, "");
    const wsBase = base.startsWith("https")
      ? base.replace(/^https/, "wss")
      : base.replace(/^http/, "ws");
    const url = `${wsBase}/api/ws/live?token=${encodeURIComponent(apiToken())}`;
    const ws = new WebSocket(url);
    let intentionalClose = false;
    ws.onopen = () => onOpen?.();
    ws.onmessage = (ev) => {
      try {
        onMessage(JSON.parse(String(ev.data)));
      } catch {
        /* ignore */
      }
    };
    ws.onerror = (err) => {
      if (!intentionalClose) onError?.(err);
    };
    const originalClose = ws.close.bind(ws);
    ws.close = (...args: Parameters<WebSocket["close"]>) => {
      intentionalClose = true;
      // Avoid "closed before the connection is established" noise from React
      // StrictMode remounts: defer close until OPEN, or abort quietly.
      if (ws.readyState === WebSocket.CONNECTING) {
        ws.addEventListener(
          "open",
          () => {
            try {
              originalClose(...args);
            } catch {
              /* ignore */
            }
          },
          { once: true },
        );
        return;
      }
      originalClose(...args);
    };
    return ws;
  },
};
