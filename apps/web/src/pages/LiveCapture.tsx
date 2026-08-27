import { useEffect, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Play, Square } from "lucide-react";
import type { CryptoClass, Flow, Gateway, GatewayClientSummary } from "@pqc-dump/shared";
import { client } from "@/lib/api";
import { useSessionScope } from "@/lib/session";
import { errText, formatBytes, formatClock, formatDelta, formatAlgorithmCell, flowTransportLabel, flowServiceLabel, mergeLiveFlow, parseTimeMs, defaultCaptureSessionName, shortId } from "@/lib/utils";
import { liveCaptureCache, type CaptureStatsView, type LogSink } from "@/lib/live-capture-cache";
import { CollectingLogPanel } from "@/components/CollectingLogPanel";
import { CryptoBadge } from "@/components/CryptoBadge";
import { PacketKind } from "@/components/PacketKind";
import { PageHeader, Panel, Stat } from "@/components/ui";

type LivePacket = {
  number: number;
  summary: string;
  length?: number | null;
  content_kind?: string;
  preview?: string | null;
  timestamp?: string | null;
};

const ALL_CRYPTO_CLASSES: CryptoClass[] = [
  "PQC",
  "HYBRID",
  "CLASSICAL",
  "UNENCRYPTED",
  "UNKNOWN",
];

type ClassFilterState = {
  all: boolean;
  active: Set<CryptoClass>;
};

function defaultClassFilters(): ClassFilterState {
  return { all: true, active: new Set(ALL_CRYPTO_CLASSES) };
}

function matchesClassFilter(state: ClassFilterState, cls: CryptoClass): boolean {
  if (state.all) return true;
  if (state.active.size === 0) return false;
  return state.active.has(cls);
}

function packetMatchesFlows(p: LivePacket, flowList: Flow[]): boolean {
  for (const f of flowList) {
    const src = `${f.flow.src.ip}:${f.flow.src.port}`;
    const dst = `${f.flow.dst.ip}:${f.flow.dst.port}`;
    if (p.summary.includes(src) && p.summary.includes(dst)) return true;
  }
  return false;
}

function ipv4ToInt(ip: string): number | null {
  const p = ip.trim().split(".");
  if (p.length !== 4) return null;
  const n = p.map((x) => Number(x));
  if (n.some((x) => !Number.isInteger(x) || x < 0 || x > 255)) return null;
  return ((n[0] << 24) | (n[1] << 16) | (n[2] << 8) | n[3]) >>> 0;
}

function ipInCidr(ip: string, cidr: string): boolean {
  const [net, plenRaw] = cidr.split("/");
  const plen = Number(plenRaw);
  const a = ipv4ToInt(ip);
  const n = ipv4ToInt(net ?? "");
  if (a == null || n == null || !Number.isInteger(plen) || plen < 0 || plen > 32) return false;
  const mask = plen === 0 ? 0 : (0xffffffff << (32 - plen)) >>> 0;
  return (a & mask) === (n & mask);
}

function isReservedLan(ip: string, gw: Gateway): boolean {
  if (ip === gw.gateway_ip) return true;
  const [net, plenRaw] = gw.subnet.split("/");
  const plen = Number(plenRaw);
  if (ip === net) return true;
  const n = ipv4ToInt(net ?? "");
  if (n == null || plen >= 32) return false;
  const mask = plen === 0 ? 0 : (0xffffffff << (32 - plen)) >>> 0;
  const bcast = (n | (~mask >>> 0)) >>> 0;
  const a = ipv4ToInt(ip);
  return a === bcast;
}

function clientIpForFlow(flow: Flow, gw: Gateway | null): string | null {
  if (!gw) return null;
  const src = flow.flow.src.ip;
  const dst = flow.flow.dst.ip;
  const srcLan = ipInCidr(src, gw.subnet) && !isReservedLan(src, gw);
  const dstLan = ipInCidr(dst, gw.subnet) && !isReservedLan(dst, gw);
  if (srcLan) return src;
  if (dstLan) return dst;
  return null;
}

function summarizeClients(flows: Flow[], gw: Gateway | null): GatewayClientSummary[] {
  if (!gw) return [];
  const map = new Map<string, GatewayClientSummary>();
  for (const f of flows) {
    const ip = clientIpForFlow(f, gw);
    if (!ip) continue;
    const row = map.get(ip) ?? {
      client_ip: ip,
      flow_count: 0,
      pqc: 0,
      hybrid: 0,
      classical: 0,
      unencrypted: 0,
      unknown: 0,
    };
    row.flow_count += 1;
    if (f.crypto.class === "PQC") row.pqc += 1;
    else if (f.crypto.class === "HYBRID") row.hybrid += 1;
    else if (f.crypto.class === "CLASSICAL") row.classical += 1;
    else if (f.crypto.class === "UNENCRYPTED") row.unencrypted += 1;
    else row.unknown += 1;
    map.set(ip, row);
  }
  return [...map.values()].sort((a, b) => b.flow_count - a.flow_count);
}

function evidenceSummary(flow: Flow): string {
  const ev = flow.crypto.evidence?.[0]?.summary;
  return ev || "No evidence recorded";
}

function gatewayStatusLabel(status: string): string {
  if (status === "ready") return "Ready";
  if (status === "not_reachable") return "Not reachable";
  if (status === "no_capture_interface") return "No capture source";
  if (status === "capture_unavailable") return "TShark/Npcap unavailable";
  return status;
}

function toLivePacket(input: {
  number: number;
  summary: string;
  length?: number | null;
  content_kind?: string;
  preview?: string | null;
  timestamp?: string | null;
}): LivePacket {
  return {
    number: input.number,
    summary: input.summary,
    length: input.length,
    content_kind: input.content_kind,
    preview: input.preview,
    timestamp: input.timestamp,
  };
}

function flowTimeMs(flow: Flow): number {
  return parseTimeMs(flow.first_seen) ?? parseTimeMs(flow.last_seen) ?? Number.MAX_SAFE_INTEGER;
}

function compareFlowsByTime(a: Flow, b: Flow): number {
  const dt = flowTimeMs(a) - flowTimeMs(b);
  return dt !== 0 ? dt : a.id.localeCompare(b.id);
}

function orderLivePackets(list: LivePacket[]): LivePacket[] {
  const newest = [...list].sort((a, b) => b.number - a.number).slice(0, 200);
  return newest.sort((a, b) => {
    const ta = parseTimeMs(a.timestamp);
    const tb = parseTimeMs(b.timestamp);
    if (ta != null && tb != null && ta !== tb) return ta - tb;
    return a.number - b.number;
  });
}

function upsertLivePacket(prev: LivePacket[], packet: LivePacket, cap = 200): LivePacket[] {
  const idx = prev.findIndex((p) => p.number === packet.number);
  if (idx >= 0) {
    const next = [...prev];
    next[idx] = { ...next[idx], ...packet };
    return next;
  }
  const next = [...prev, packet].sort((a, b) => a.number - b.number);
  return next.length > cap ? next.slice(-cap) : next;
}

function applyPendingFlows(prev: Flow[], pending: Map<string, Flow>): Flow[] {
  if (pending.size === 0) return prev;
  const byId = new Map(prev.map((f) => [f.id, f]));
  for (const [id, incoming] of pending) {
    byId.set(id, mergeLiveFlow(byId.get(id), incoming));
  }
  return [...byId.values()]
    .sort((a, b) => flowTimeMs(b) - flowTimeMs(a))
    .slice(0, 800);
}

function mergePolledPackets(prev: LivePacket[], list: Array<{
  number: number;
  protocol: string;
  src: string;
  dst: string;
  summary: string;
  length?: number | null;
  content_kind?: string;
  content_text?: string | null;
  encryption_note?: string | null;
  timestamp?: string | null;
}>): LivePacket[] {
  const byNum = new Map(prev.map((p) => [p.number, p]));
  for (const p of list) {
    const cur = byNum.get(p.number);
    byNum.set(
      p.number,
      toLivePacket({
        number: p.number,
        summary: p.summary || cur?.summary || `${p.protocol} ${p.src} → ${p.dst}`,
        length: p.length ?? cur?.length,
        content_kind: p.content_kind ?? cur?.content_kind,
        preview: p.content_text ?? p.encryption_note ?? cur?.preview,
        timestamp: p.timestamp ?? cur?.timestamp,
      }),
    );
  }
  return orderLivePackets([...byNum.values()]);
}

export function LiveCapturePage() {
  const navigate = useNavigate();
  const { sessionId, setSessionId, refreshSessions, sessions, online, refreshHealth } =
    useSessionScope();
  const [gateways, setGateways] = useState<Gateway[]>([]);
  const [gatewayId, setGatewayId] = useState("");
  const [visibilityNote, setVisibilityNote] = useState("");
  const gatewayInitialized = useRef(false);
  const [capturing, setCapturing] = useState(false);
  const [flows, setFlows] = useState<Flow[]>([]);
  const [packets, setPackets] = useState<LivePacket[]>([]);
  const [packetTotal, setPacketTotal] = useState(0);
  const [status, setStatus] = useState("Idle");
  const [captureStats, setCaptureStats] = useState<CaptureStatsView | null>(
    () => liveCaptureCache.captureStats,
  );
  const [error, setError] = useState<string | null>(null);
  const [wsOk, setWsOk] = useState(false);
  const wsOkRef = useRef(false);
  const activeCaptureSession = useRef<string | null>(null);
  const pendingFlowsRef = useRef<Map<string, Flow>>(new Map());
  const pendingPacketsRef = useRef<Map<number, LivePacket>>(new Map());
  const flowFlushRef = useRef<number | null>(null);
  const packetFlushRef = useRef<number | null>(null);
  const logSink = useRef<LogSink>(() => undefined);
  const logReset = useRef<() => void>(() => undefined);

  const [classFilters, setClassFilters] = useState<ClassFilterState>(defaultClassFilters);
  const [selectedClient, setSelectedClient] = useState<string | null>(null);
  const [destFilter, setDestFilter] = useState("");
  const [protoFilter, setProtoFilter] = useState("");
  const [portFilter, setPortFilter] = useState("");
  const [confFilter, setConfFilter] = useState("");

  useEffect(() => {
    liveCaptureCache.captureStats = captureStats;
  }, [captureStats]);

  useEffect(() => {
    void (async () => {
      void refreshHealth();
      try {
        const gwRes = await client.gateways();
        setGateways(gwRes.gateways);
        setVisibilityNote(gwRes.visibility_note);
        const preferGw =
          gwRes.gateways.find((g) => g.status === "ready") ?? gwRes.gateways[0];
        if (!gatewayInitialized.current) {
          if (preferGw) {
            setGatewayId(preferGw.id);
          }
          gatewayInitialized.current = true;
        }
      } catch (e) {
        setError(errText(e));
      }
    })();
  }, [refreshHealth]);

  // Restore in-progress capture after reload / navigation.
  useEffect(() => {
    const live = sessions.find((s) => String(s.status).toLowerCase() === "capturing");
    if (!live) return;
    activeCaptureSession.current = live.id;
    setSessionId(live.id);
    setCapturing(true);
    setStatus("Capturing");
    if (live.gateway_id) setGatewayId(live.gateway_id);
    if (live.packet_count) setPacketTotal((n) => Math.max(n, live.packet_count));
  }, [sessions, setSessionId]);

  useEffect(() => {
    if (!sessionId) {
      return;
    }
    if (activeCaptureSession.current === sessionId && wsOkRef.current) {
      return;
    }
    void client
      .flows(sessionId)
      .then(setFlows)
      .catch((e) => setError(errText(e)));
  }, [sessionId]);

  const selectedGateway = gateways.find((g) => g.id === gatewayId) ?? null;

  useEffect(() => {
    let cancelled = false;

    const scheduleFlowFlush = () => {
      if (flowFlushRef.current != null) return;
      flowFlushRef.current = window.setTimeout(() => {
        flowFlushRef.current = null;
        const pending = pendingFlowsRef.current;
        if (pending.size === 0) return;
        pendingFlowsRef.current = new Map();
        setFlows((prev) => applyPendingFlows(prev, pending));
      }, 120);
    };

    const schedulePacketFlush = () => {
      if (packetFlushRef.current != null) return;
      packetFlushRef.current = window.setTimeout(() => {
        packetFlushRef.current = null;
        const pending = pendingPacketsRef.current;
        if (pending.size === 0) return;
        pendingPacketsRef.current = new Map();
        setPackets((prev) => {
          let next = prev;
          for (const packet of pending.values()) {
            next = upsertLivePacket(next, packet);
          }
          return next;
        });
      }, 120);
    };

    const ws = client.liveSocket(
      (data) => {
        const msg = data as {
          type: string;
          flow?: Flow;
          number?: number;
          summary?: string;
          message?: string;
          length?: number;
          content_kind?: string;
          preview?: string | null;
          timestamp?: string | null;
          level?: string;
          received?: number;
          dropped?: number;
          captured?: number;
          receive_pct?: number;
          loss_pct?: number;
        };
        if (msg.type === "hello") {
          setWsOk(true);
          wsOkRef.current = true;
          logSink.current("info", "websocket connected");
          return;
        }
        if (msg.type === "flow" && msg.flow) {
          const captureId = activeCaptureSession.current;
          if (captureId && msg.flow.session_id !== captureId) return;
          pendingFlowsRef.current.set(msg.flow.id, msg.flow);
          scheduleFlowFlush();
        }
        if (msg.type === "packet" && msg.number != null) {
          setPacketTotal((n) => Math.max(n, msg.number!));
          pendingPacketsRef.current.set(
            msg.number,
            toLivePacket({
              number: msg.number,
              summary: msg.summary ?? "",
              length: msg.length,
              content_kind: msg.content_kind,
              preview: msg.preview,
              timestamp: msg.timestamp,
            }),
          );
          schedulePacketFlush();
        }
        if (msg.type === "log" && msg.message) {
          logSink.current(msg.level ?? "info", msg.message);
        }
        if (msg.type === "capture_stats") {
          const next = {
            received: msg.received ?? 0,
            dropped: msg.dropped ?? 0,
            captured: msg.captured ?? 0,
            receive_pct: msg.receive_pct ?? 0,
            loss_pct: msg.loss_pct ?? 0,
          };
          liveCaptureCache.captureStats = next;
          setCaptureStats((prev) =>
            prev &&
            prev.received === next.received &&
            prev.dropped === next.dropped &&
            prev.captured === next.captured
              ? prev
              : next,
          );
        }
        if (msg.type === "status" && msg.message) {
          if (msg.message === "resync") {
            const sid = activeCaptureSession.current;
            if (sid) {
              void client
                .flows(sid)
                .then(setFlows)
                .catch(() => undefined);
            }
            return;
          }
          if (!/websocket connected/i.test(msg.message)) {
            setStatus(msg.message);
          }
          if (/error|failed|permission|denied/i.test(msg.message)) {
            setError(msg.message);
          }
        }
      },
      () => {
        if (cancelled) return;
        setWsOk(false);
        wsOkRef.current = false;
        setError((prev) => prev ?? "WebSocket disconnected — flows still poll; packet strip may stall.");
      },
      () => {
        if (cancelled) return;
        setWsOk(true);
        wsOkRef.current = true;
        setError((e) => (e && /websocket/i.test(e) ? null : e));
      },
    );

    let pollTick = 0;
    const poll = window.setInterval(() => {
      pollTick += 1;
      const sid = activeCaptureSession.current;
      if (!sid) return;
      const wsUp = wsOkRef.current;
      if (!wsUp || pollTick % 15 === 0) {
        void client
          .flows(sid)
          .then((list) => {
            setFlows(list);
            const pkts = list.reduce((s, f) => s + f.packet_count, 0);
            setPacketTotal((n) => Math.max(n, pkts));
          })
          .catch(() => undefined);
      }
      if (wsUp) return;
      void client
        .sessions()
        .then((list) => {
          const live = list.find((s) => s.id === sid);
          if (live?.packet_count) {
            setPacketTotal((n) => Math.max(n, live.packet_count));
          }
        })
        .catch(() => undefined);
      if (pollTick % 5 === 0) {
        void client
          .sessionPackets(sid, 80)
          .then((list) => {
            if (!list.length) return;
            setPacketTotal((n) => Math.max(n, ...list.map((p) => p.number), list.length));
            setPackets((prev) => mergePolledPackets(prev, list));
          })
          .catch(() => undefined);
      }
    }, 2000);

    return () => {
      cancelled = true;
      ws.close();
      window.clearInterval(poll);
      if (flowFlushRef.current != null) window.clearTimeout(flowFlushRef.current);
      if (packetFlushRef.current != null) window.clearTimeout(packetFlushRef.current);
      flowFlushRef.current = null;
      packetFlushRef.current = null;
      pendingFlowsRef.current.clear();
      pendingPacketsRef.current.clear();
    };
  }, []);

  const visibleFlows = useMemo(() => {
    return flows
      .filter((f) => {
        if (!matchesClassFilter(classFilters, f.crypto.class)) return false;
        if (selectedClient && clientIpForFlow(f, selectedGateway) !== selectedClient) return false;
        if (destFilter) {
          const d = `${f.flow.dst.ip}:${f.flow.dst.port}`;
          const s = `${f.flow.src.ip}:${f.flow.src.port}`;
          if (!d.includes(destFilter) && !s.includes(destFilter) && !f.flow.dst.ip.includes(destFilter)) {
            return false;
          }
        }
        if (protoFilter && !f.flow.protocol.toLowerCase().includes(protoFilter.toLowerCase())) {
          return false;
        }
        if (portFilter) {
          const p = Number(portFilter);
          if (!Number.isNaN(p) && f.flow.src.port !== p && f.flow.dst.port !== p) return false;
        }
        if (confFilter && f.crypto.confidence !== confFilter) return false;
        return true;
      })
      .sort(compareFlowsByTime);
  }, [
    flows,
    classFilters,
    selectedClient,
    selectedGateway,
    destFilter,
    protoFilter,
    portFilter,
    confFilter,
  ]);

  const flowSeq = useMemo(() => {
    const sorted = [...flows].sort(compareFlowsByTime);
    return new Map(sorted.map((f, i) => [f.id, i + 1]));
  }, [flows]);

  const stats = useMemo(() => {
    const byClass = visibleFlows.reduce<Record<string, number>>((acc, f) => {
      acc[f.crypto.class] = (acc[f.crypto.class] ?? 0) + 1;
      return acc;
    }, {});
    const flowPkts = visibleFlows.reduce((s, f) => s + f.packet_count, 0);
    const bytes = visibleFlows.reduce((s, f) => s + f.byte_count, 0);
    return {
      byClass,
      packets: Math.max(packetTotal, flowPkts),
      bytes,
    };
  }, [visibleFlows, packetTotal]);

  const clients = useMemo(() => summarizeClients(visibleFlows, selectedGateway), [visibleFlows, selectedGateway]);

  const visiblePackets = useMemo(() => {
    if (visibleFlows.length === 0 && flows.length > 0) return [];
    if (visibleFlows.length === flows.length && classFilters.all) return packets;
    return packets.filter((p) => packetMatchesFlows(p, visibleFlows));
  }, [packets, visibleFlows, flows.length, classFilters.all]);

  const displayFlows = useMemo(() => [...visibleFlows].reverse(), [visibleFlows]);
  const displayPackets = useMemo(() => [...visiblePackets].reverse(), [visiblePackets]);

  function inspectFlow(flow: Flow) {
    navigate(`/sessions/${flow.id}`, { state: { flow } });
  }

  async function start() {
    setError(null);
    const gw = gateways.find((g) => g.id === gatewayId);
    if (!gw) {
      setError("Select a gateway.");
      return;
    }
    if (!gw.capture_interface_id) {
      setError(
        gw.reason ||
          "No capture source for this gateway. Local Gateway Monitoring needs a TShark/Npcap interface on this host.",
      );
      return;
    }
    setStatus("Starting…");
    setPackets([]);
    setFlows([]);
    setPacketTotal(0);
    liveCaptureCache.captureStats = null;
    setCaptureStats(null);
    logReset.current();
    logSink.current("info", "starting capture…");
    try {
      const { session } = await client.startCapture(
        "",
        undefined,
        defaultCaptureSessionName(),
        gatewayId,
      );
      activeCaptureSession.current = session.id;
      setSessionId(session.id);
      await refreshSessions();
      setCapturing(true);
      setStatus("Capturing");
      logSink.current("ok", `collecting · session ${shortId(session.id)}`);
    } catch (e) {
      setCapturing(false);
      activeCaptureSession.current = null;
      setStatus("Failed");
      setError(errText(e));
    }
  }

  async function stop() {
    setError(null);
    try {
      await client.stopCapture();
      setCapturing(false);
      setStatus("Stopped");
      logSink.current("info", "collecting stopped");
      await refreshSessions();
      if (activeCaptureSession.current) {
        setFlows(await client.flows(activeCaptureSession.current));
      }
    } catch (e) {
      setError(errText(e));
    }
  }

  return (
    <div>
      <PageHeader
        title="Live Capture"
        actions={
          <div className="flex gap-2">
            <button
              type="button"
              onClick={() => void start()}
              disabled={capturing}
              className="inline-flex items-center gap-2 rounded-lg bg-signal px-3 py-2 text-sm font-semibold text-ink-950 disabled:opacity-40"
            >
              <Play className="size-4" /> Start
            </button>
            <button
              type="button"
              onClick={() => void stop()}
              disabled={!capturing}
              className="inline-flex items-center gap-2 rounded-lg border border-ink-600 bg-ink-800 px-3 py-2 text-sm disabled:opacity-40"
            >
              <Square className="size-4" /> Stop
            </button>
          </div>
        }
      />

      {!online ? (
        <Panel className="mb-4 border-warn/40 p-3 text-sm text-warn">Service offline.</Panel>
      ) : null}
      {error ? (
        <Panel className="mb-4 border-danger/40 p-3 text-sm text-danger whitespace-pre-wrap">{error}</Panel>
      ) : null}

      <div className="mb-6 grid gap-3 sm:grid-cols-2 lg:grid-cols-7">
        <Stat
          label="Packets"
          value={stats.packets}
          hint={
            capturing
              ? `live · ${wsOk ? "WS" : "poll"} · ${status}${
                  captureStats ? ` · recv ${captureStats.receive_pct.toFixed(0)}%` : ""
                }`
              : status
          }
        />
        <Stat label="Flows" value={visibleFlows.length} hint={formatBytes(stats.bytes)} />
        <Stat label="PQC" value={stats.byClass.PQC ?? 0} />
        <Stat label="HYBRID" value={stats.byClass.HYBRID ?? 0} />
        <Stat label="CLASSICAL" value={stats.byClass.CLASSICAL ?? 0} />
        <Stat label="UNENCRYPTED" value={stats.byClass.UNENCRYPTED ?? 0} />
        <Stat label="UNKNOWN" value={stats.byClass.UNKNOWN ?? 0} />
      </div>

      <Panel className="mb-4 p-4">
        <div className="mb-3">
          <div className="text-[11px] uppercase tracking-[0.14em] text-mist-500">Gateway</div>
          <div className="text-sm text-mist-300">Local Gateway Monitoring</div>
        </div>
        {visibilityNote ? (
          <p className="mb-4 text-xs leading-relaxed text-mist-500">{visibilityNote}</p>
        ) : null}
        <div className="grid gap-4 lg:grid-cols-3">
          <label className="block text-sm lg:col-span-1">
            <span className="mb-1.5 block text-mist-500">Select gateway</span>
            <select
              value={gatewayId}
              onChange={(e) => {
                setGatewayId(e.target.value);
                setSelectedClient(null);
              }}
              disabled={capturing}
              className="w-full rounded-lg border border-ink-600 bg-ink-900 px-3 py-2 text-sm"
            >
              {gateways.length === 0 ? <option value="">No default gateway detected</option> : null}
              {gateways.map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name} — {g.gateway_ip} ({g.subnet})
                </option>
              ))}
            </select>
          </label>
          <div className="rounded-lg border border-ink-700 bg-ink-900/50 px-3 py-2 text-sm">
            <div className="text-mist-500">Gateway IP</div>
            <div className="font-mono">{selectedGateway?.gateway_ip ?? "—"}</div>
            <div className="mt-2 text-mist-500">Subnet</div>
            <div className="font-mono">{selectedGateway?.subnet ?? "—"}</div>
          </div>
          <div className="rounded-lg border border-ink-700 bg-ink-900/50 px-3 py-2 text-sm">
            <div className="text-mist-500">Capture source</div>
            <div className="font-mono text-xs">
              {selectedGateway?.capture_interface_label || "—"}
            </div>
            <div className="mt-1 font-mono text-[11px] text-mist-500">
              {selectedGateway?.capture_interface_id || "TShark interface not mapped"}
            </div>
            <div className="mt-2 text-mist-500">Host IP</div>
            <div className="font-mono">{selectedGateway?.host_ip ?? "—"}</div>
            <div className="mt-2 text-mist-500">Status</div>
            <div className={selectedGateway?.status === "ready" ? "text-signal" : "text-warn"}>
              {selectedGateway ? gatewayStatusLabel(selectedGateway.status) : "—"}
            </div>
            {selectedGateway?.reason ? (
              <div className="mt-1 text-xs text-warn">{selectedGateway.reason}</div>
            ) : null}
          </div>
        </div>
      </Panel>

      <Panel className="mb-6 p-4">
        <div className="mb-3 text-[11px] uppercase tracking-[0.14em] text-mist-500">View filter</div>
        <div className="flex flex-wrap items-center gap-2">
          {(
            [
              ["", "All"],
              ["PQC", "PQC only"],
              ["HYBRID", "Hybrid only"],
              ["CLASSICAL", "Classical only"],
              ["UNENCRYPTED", "Unencrypted only"],
              ["UNKNOWN", "Unknown only"],
            ] as const
          ).map(([id, label]) => {
            const cryptoId = id as CryptoClass | "";
            const isActive =
              cryptoId === ""
                ? classFilters.all
                : classFilters.all || classFilters.active.has(cryptoId);
            return (
            <button
              key={label}
              type="button"
              onClick={() => {
                if (cryptoId === "") {
                  setClassFilters({ all: true, active: new Set(ALL_CRYPTO_CLASSES) });
                } else {
                  setClassFilters((s) => {
                    const base = s.all ? new Set(ALL_CRYPTO_CLASSES) : new Set(s.active);
                    if (base.has(cryptoId)) base.delete(cryptoId);
                    else base.add(cryptoId);
                    return { all: false, active: base };
                  });
                }
              }}
              className={`cursor-pointer rounded-lg px-3 py-1.5 text-sm transition-colors duration-150 ${
                isActive
                  ? "bg-signal/15 text-signal ring-1 ring-signal/40 hover:bg-signal/25 hover:ring-signal/55"
                  : "border border-ink-600 bg-ink-900 text-mist-300 hover:border-ink-500 hover:bg-ink-800 hover:text-mist-100"
              }`}
            >
              {label}
            </button>
            );
          })}
          <input
            value={destFilter}
            onChange={(e) => setDestFilter(e.target.value)}
            className="w-40 rounded-lg border border-ink-600 bg-ink-900 px-2 py-1.5 font-mono text-xs"
            placeholder="Dest IP"
          />
          <input
            value={protoFilter}
            onChange={(e) => setProtoFilter(e.target.value)}
            className="w-28 rounded-lg border border-ink-600 bg-ink-900 px-2 py-1.5 font-mono text-xs"
            placeholder="Protocol"
          />
          <input
            value={portFilter}
            onChange={(e) => setPortFilter(e.target.value)}
            className="w-20 rounded-lg border border-ink-600 bg-ink-900 px-2 py-1.5 font-mono text-xs"
            placeholder="Port"
          />
          <select
            value={confFilter}
            onChange={(e) => setConfFilter(e.target.value)}
            className="rounded-lg border border-ink-600 bg-ink-900 px-2 py-1.5 text-sm"
          >
            <option value="">Any confidence</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </div>
      </Panel>

      <div className="grid gap-6 xl:grid-cols-[1.6fr_1fr]">
        <Panel className="overflow-hidden">
          <div className="border-b border-ink-600 px-4 py-3 text-sm font-medium">
            Flows
            {visibleFlows.length !== flows.length
              ? ` · ${visibleFlows.length}/${flows.length}`
              : ` · ${flows.length}`}
            {` · ${stats.packets.toLocaleString()} pkts`}
          </div>
          <div className="max-h-[520px] overflow-auto">
            <table className="w-full text-left text-sm">
              <thead className="sticky top-0 bg-ink-800/95 text-[11px] uppercase tracking-wider text-mist-500">
                <tr>
                  <th className="px-3 py-2">No.</th>
                  <th className="px-2 py-2">Time</th>
                  <th className="px-2 py-2">Source</th>
                  <th className="px-2 py-2">Destination</th>
                  <th className="px-2 py-2">Protocol</th>
                  <th className="px-2 py-2">Service</th>
                  <th className="px-2 py-2">Crypto</th>
                  <th className="px-2 py-2">Class</th>
                  <th className="px-2 py-2">Confidence</th>
                  <th className="px-2 py-2">Pkts</th>
                </tr>
              </thead>
              <tbody>
                {visibleFlows.length === 0 ? (
                  <tr>
                    <td colSpan={10} className="px-4 py-8 text-center text-mist-500">
                      {flows.length === 0
                        ? "No flows yet."
                        : !classFilters.all && classFilters.active.size === 0
                          ? "No matching flows — all classification filters are off."
                          : "No flows match this filter."}
                    </td>
                  </tr>
                ) : (
                  displayFlows.map((f) => {
                    const delta = formatDelta(f.first_seen, f.last_seen);
                    return (
                      <tr
                        key={f.id}
                        className="cursor-pointer border-t border-ink-700/80 transition hover:bg-ink-800/50"
                        onClick={() => inspectFlow(f)}
                        title={evidenceSummary(f)}
                      >
                      <td className="px-3 py-2.5 font-mono text-xs tabular-nums text-mist-500">
                        {flowSeq.get(f.id) ?? "—"}
                      </td>
                      <td className="whitespace-nowrap px-2 py-2.5 font-mono text-[11px] tabular-nums text-mist-200">
                        <div>{formatClock(f.first_seen)}</div>
                        {delta ? (
                          <div className="text-[10px] text-mist-500">Δ {delta}</div>
                        ) : null}
                      </td>
                      <td className="px-2 py-2.5 font-mono text-xs text-hybrid">
                        {f.flow.src.ip}:{f.flow.src.port}
                      </td>
                      <td className="px-2 py-2.5 font-mono text-xs text-hybrid">
                        {f.flow.dst.ip}:{f.flow.dst.port}
                      </td>
                      <td className="px-2 py-2.5">{flowTransportLabel(f)}</td>
                      <td className="px-2 py-2.5">{flowServiceLabel(f)}</td>
                      <td className="px-2 py-2.5 font-mono text-xs text-mist-300">
                        {formatAlgorithmCell(f)}
                      </td>
                      <td className="px-2 py-2.5">
                        <CryptoBadge cryptoClass={f.crypto.class} />
                      </td>
                      <td className="px-2 py-2.5 font-mono text-[11px] uppercase text-mist-400">
                        {f.crypto.confidence}
                      </td>
                      <td className="px-2 py-2.5 font-mono">{f.packet_count}</td>
                    </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </Panel>

        <Panel className="overflow-hidden">
          <div className="flex items-center justify-between border-b border-ink-600 px-4 py-3">
            <div className="text-sm font-medium">Packets</div>
            <div className="font-mono text-[11px] text-mist-500">
              {visiblePackets.length} shown · {stats.packets.toLocaleString()} total
            </div>
          </div>
          <ul className="max-h-[280px] space-y-1 overflow-auto p-3 font-mono text-[11px] text-mist-300">
            {visiblePackets.length === 0 ? (
              <li className="text-mist-500">
                {packets.length === 0
                  ? "Waiting for packets…"
                  : !classFilters.all && classFilters.active.size === 0
                    ? "No matching packets — all classification filters are off."
                    : "No packets match this filter."}
              </li>
            ) : (
              displayPackets.map((p) => (
                <li key={p.number} className="rounded bg-ink-900/60 px-2 py-1">
                  <span className="text-signal">#{p.number}</span>{" "}
                  <span className="tabular-nums text-mist-400">{formatClock(p.timestamp)}</span>{" "}
                  <PacketKind kind={p.content_kind} /> {p.summary}
                  {p.preview ? (
                    <div
                      className={
                        p.content_kind === "plaintext"
                          ? "mt-0.5 text-emerald-300/90"
                          : p.content_kind === "encrypted"
                            ? "mt-0.5 text-amber-300/90"
                            : "mt-0.5 text-mist-500"
                      }
                    >
                      {p.content_kind === "plaintext" ? "plain: " : null}
                      {p.content_kind === "encrypted" ? "cipher: " : null}
                      {p.preview}
                    </div>
                  ) : null}
                </li>
              ))
            )}
          </ul>
          <div className="border-t border-ink-600 px-4 py-2 text-[11px] text-mist-500">
            {formatBytes(stats.bytes)} captured
          </div>
        </Panel>
      </div>

      <Panel className="mb-6 mt-6 overflow-hidden">
        <div className="border-b border-ink-600 px-4 py-3 text-sm font-medium">
          Clients behind {selectedGateway?.gateway_ip ?? "gateway"}
          {selectedClient ? (
            <button
              type="button"
              className="ml-3 text-xs font-normal text-signal"
              onClick={() => setSelectedClient(null)}
            >
              Clear client
            </button>
          ) : null}
        </div>
        <div className="max-h-[240px] overflow-auto">
          <table className="w-full text-left text-sm">
            <thead className="sticky top-0 bg-ink-800/95 text-[11px] uppercase tracking-wider text-mist-500">
              <tr>
                <th className="px-3 py-2">Client IP</th>
                <th className="px-2 py-2">Flows</th>
                <th className="px-2 py-2">PQC</th>
                <th className="px-2 py-2">Hybrid</th>
                <th className="px-2 py-2">Classical</th>
                <th className="px-2 py-2">Unencrypted</th>
                <th className="px-2 py-2">Unknown</th>
              </tr>
            </thead>
            <tbody>
              {clients.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-6 text-center text-mist-500">
                    No LAN clients observed yet. Only IPs in {selectedGateway?.subnet ?? "the gateway subnet"} are grouped here.
                  </td>
                </tr>
              ) : (
                clients.map((c) => (
                  <tr
                    key={c.client_ip}
                    className={`cursor-pointer border-t border-ink-700/80 hover:bg-ink-800/50 ${
                      selectedClient === c.client_ip ? "bg-signal/10" : ""
                    }`}
                    onClick={() =>
                      setSelectedClient((cur) => (cur === c.client_ip ? null : c.client_ip))
                    }
                  >
                    <td className="px-3 py-2 font-mono text-xs">{c.client_ip}</td>
                    <td className="px-2 py-2 font-mono">{c.flow_count}</td>
                    <td className="px-2 py-2 font-mono">{c.pqc}</td>
                    <td className="px-2 py-2 font-mono">{c.hybrid}</td>
                    <td className="px-2 py-2 font-mono">{c.classical}</td>
                    <td className="px-2 py-2 font-mono">{c.unencrypted}</td>
                    <td className="px-2 py-2 font-mono">{c.unknown}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
        {selectedClient ? (
          <div className="border-t border-ink-700 px-4 py-3 text-xs text-mist-300">
            <div className="mb-1 font-medium text-mist-200">
              {selectedGateway?.gateway_ip} → {selectedClient}
            </div>
            {visibleFlows.slice(0, 8).map((f) => {
              const dest =
                f.flow.src.ip === selectedClient
                  ? `${f.flow.dst.ip}:${f.flow.dst.port}`
                  : `${f.flow.src.ip}:${f.flow.src.port}`;
              return (
                <div key={f.id} className="font-mono">
                  {selectedClient} → {dest} · {flowTransportLabel(f)} · {f.crypto.class}
                </div>
              );
            })}
          </div>
        ) : null}
      </Panel>

      <div className="mt-6">
        <CollectingLogPanel sinkRef={logSink} resetRef={logReset} capturing={capturing} />
      </div>
    </div>
  );
}
