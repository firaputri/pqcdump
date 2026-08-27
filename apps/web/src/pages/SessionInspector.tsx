import { useEffect, useState } from "react";
import { Link, useLocation, useParams } from "react-router-dom";
import { FileText } from "lucide-react";
import type { ActivityLog, Algorithm, CryptoIntelligenceResult, EncryptionStrengthReport, Flow, HandshakeEvent, KeyTrialReport, PacketView } from "@pqc-dump/shared";
import { client } from "@/lib/api";
import { cn, emptyAlgoLabel, errText, flowTransportLabel, formatBytes } from "@/lib/utils";
import {
  buildFlowInspectorDocx,
  buildFlowInspectorPdf,
  buildFlowInspectorTxt,
  downloadBytes,
  flowReportFilename,
  type FlowReportFormat,
} from "@/lib/flow-inspector-report";
import { CryptoBadge } from "@/components/CryptoBadge";
import { QuantumRiskBadge } from "@/components/QuantumRiskBadge";
import { quantumRiskForFlow, classifyAlgorithmQuantumRisk } from "@/lib/quantum-risk";
import { StrengthTestPanel } from "@/components/StrengthTestPanel";
import { KeyTrialPanel } from "@/components/KeyTrialPanel";
import { CryptoIntelPanel } from "@/components/CryptoIntelPanel";
import { ActivityLogPanel } from "@/components/ActivityLogPanel";
import { PageHeader, Panel, Stat } from "@/components/ui";
import { HandshakeTimeline } from "@/components/HandshakeTimeline";
import { WiresharkPacketPane } from "@/components/WiresharkPacketPane";

type InspectSection =
  | "algorithms"
  | "strength"
  | "key-trial"
  | "crypto-intel"
  | "evidence"
  | "handshake"
  | "packets"
  | "logs";

function flowFromNavState(state: unknown, flowId?: string): Flow | null {
  if (!flowId || !state || typeof state !== "object") return null;
  const flow = (state as { flow?: Flow }).flow;
  if (!flow || flow.id !== flowId) return null;
  return flow;
}

function humanLabel(value?: string | null): string | undefined {
  return value ? value.replaceAll("_", " ") : undefined;
}

async function waitForFlow(id: string): Promise<Flow | null> {
  for (let i = 0; i < 10; i++) {
    try {
      const f = await client.flow(id);
      if (f) return f;
    } catch {
      /* live upsert race */
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  return null;
}

export function SessionInspectorPage() {
  const { flowId } = useParams();
  const location = useLocation();
  const seeded = flowFromNavState(location.state, flowId);
  const [flow, setFlow] = useState<Flow | null>(seeded);
  const [handshake, setHandshake] = useState<HandshakeEvent[]>([]);
  const [packets, setPackets] = useState<PacketView[]>([]);
  const [selected, setSelected] = useState<PacketView | null>(null);
  const [loading, setLoading] = useState(!seeded);
  const [pktLoading, setPktLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pktNote, setPktNote] = useState<string | null>(null);
  const [strength, setStrength] = useState<EncryptionStrengthReport | null>(null);
  const [strengthLoading, setStrengthLoading] = useState(false);
  const [strengthError, setStrengthError] = useState<string | null>(null);
  const [keyTrial, setKeyTrial] = useState<KeyTrialReport | null>(null);
  const [keyTrialLoading, setKeyTrialLoading] = useState(false);
  const [keyTrialError, setKeyTrialError] = useState<string | null>(null);
  const [cryptoIntel, setCryptoIntel] = useState<CryptoIntelligenceResult | null>(null);
  const [cryptoIntelLoading, setCryptoIntelLoading] = useState(false);
  const [cryptoIntelError, setCryptoIntelError] = useState<string | null>(null);
  const [workLogs, setWorkLogs] = useState<ActivityLog[]>([]);
  const [activeTab, setActiveTab] = useState<InspectSection>("algorithms");
  const [reportOpen, setReportOpen] = useState(false);
  const [reportBusy, setReportBusy] = useState(false);
  const [reportNote, setReportNote] = useState<string | null>(null);

  useEffect(() => {
    if (!flowId) return;
    let cancelled = false;
    const seed = flowFromNavState(location.state, flowId);
    if (seed) {
      setFlow(seed);
      setLoading(false);
    } else {
      setLoading(true);
    }
    setError(null);
    setPktNote("Reading packets from capture…");
    setSelected(null);
    setPackets([]);
    setHandshake([]);
    setStrength(null);
    setKeyTrial(null);
    setCryptoIntel(null);
    setActiveTab("algorithms");

    void (async () => {
      try {
        const f = (await waitForFlow(flowId)) ?? seed;
        if (cancelled) return;
        setFlow(f);
        setLoading(false);
        if (!f) return;

        setStrengthLoading(true);
        setStrengthError(null);

        void client
          .handshake(flowId, false)
          .then(async (hs) => {
            if (cancelled) return;
            let events = hs;
            setHandshake(events);
            if (events.length === 0 && f.crypto.class !== "UNENCRYPTED") {
              try {
                events = await client.handshake(flowId, true);
              } catch {
                /* keep empty */
              }
              if (!cancelled) setHandshake(events);
            }
          })
          .catch(() => {
            if (!cancelled) setHandshake([]);
          });

        void client
          .flowStrength(flowId)
          .then((s) => {
            if (!cancelled) setStrength(s);
          })
          .catch((e) => {
            if (!cancelled) {
              setStrengthError(errText(e));
            }
          })
          .finally(() => {
            if (!cancelled) setStrengthLoading(false);
          });

        setKeyTrialLoading(true);
        setKeyTrialError(null);
        void client
          .flowKeyTrial(flowId)
          .then((k) => {
            if (!cancelled) setKeyTrial(k);
          })
          .catch((e) => {
            if (!cancelled) setKeyTrialError(errText(e));
          })
          .finally(() => {
            if (!cancelled) setKeyTrialLoading(false);
          });

        setCryptoIntelLoading(true);
        setCryptoIntelError(null);
        void client
          .flowCryptoIntel(flowId)
          .then((intel) => {
            if (!cancelled) setCryptoIntel(intel);
          })
          .catch((e) => {
            if (!cancelled) setCryptoIntelError(errText(e));
          })
          .finally(() => {
            if (!cancelled) setCryptoIntelLoading(false);
          });

        void client
          .activityLogs(200)
          .then((rows) => {
            if (!cancelled) setWorkLogs(rows);
          })
          .catch(() => undefined);

        try {
          const pkts = await client.flowPackets(flowId, 80);
          if (cancelled) return;
          setPackets(pkts);
          setSelected(pkts[0] ?? null);
          setPktNote(
            pkts.length === 0
              ? "No packets for this flow in the capture file."
              : null,
          );
        } catch (e) {
          if (!cancelled) {
            setPackets([]);
            setPktNote(errText(e));
          }
        }
      } catch (e) {
        if (!cancelled) {
          setError(errText(e));
          setLoading(false);
        }
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [flowId, location.state]);

  async function openPacket(num: number) {
    if (!flowId) return;
    setActiveTab("packets");
    const local = packets.find((p) => p.number === num);
    if (local) setSelected(local);
    setPktLoading(true);
    try {
      const detail = await client.flowPacket(flowId, num, true);
      if (detail) setSelected(detail);
      void client.activityLogs(200).then(setWorkLogs).catch(() => undefined);
    } catch {
      /* keep list summary */
    } finally {
      setPktLoading(false);
    }
  }

  async function downloadFlowReport(format: FlowReportFormat) {
    if (!flow) return;
    setReportBusy(true);
    setReportNote(null);
    try {
      const payload = {
        flow,
        handshake,
        packets,
        strength,
        strengthLoading,
        strengthError,
        keyTrial,
        keyTrialLoading,
        keyTrialError,
        cryptoIntel,
        cryptoIntelLoading,
        cryptoIntelError,
        workLogs,
        pktNote,
      };
      const filename = flowReportFilename(flow.id, format);
      if (format === "txt") {
        downloadBytes(buildFlowInspectorTxt(payload), filename, "text/plain;charset=utf-8");
      } else if (format === "docx") {
        downloadBytes(
          buildFlowInspectorDocx(payload),
          filename,
          "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        );
      } else {
        downloadBytes(buildFlowInspectorPdf(payload), filename, "application/pdf");
      }
      setReportNote(`Downloaded ${filename}`);
    } catch (e) {
      setReportNote(errText(e));
    } finally {
      setReportBusy(false);
    }
  }

  if (loading) {
    return (
      <div>
        <PageHeader title="Flow Inspector" subtitle="Loading flow…" />
      </div>
    );
  }

  if (error) {
    return (
      <div>
        <PageHeader title="Flow Inspector" subtitle="Failed to load." />
        <Panel className="mb-4 border-danger/40 p-3 text-sm text-danger">{error}</Panel>
        <Link to="/sessions" className="text-sm text-hybrid">
          ← Back to sessions
        </Link>
      </div>
    );
  }

  if (!flow) {
    return (
      <div>
        <PageHeader title="Session Inspector" subtitle="Flow not found." />
        <Link to="/sessions" className="text-sm text-hybrid">
          ← Back to sessions
        </Link>
      </div>
    );
  }

  const { crypto } = flow;
  const keyExchange = crypto?.key_exchange ?? [];
  const authentication = crypto?.authentication ?? [];
  const bulkEncryption = crypto?.bulk_encryption ?? [];
  const evidence = crypto?.evidence ?? [];
  const algoCount = keyExchange.length + authentication.length + bulkEncryption.length;

  const tabs: { id: InspectSection; label: string; hint?: string }[] = [
    { id: "algorithms", label: "Algorithms", hint: `${algoCount} identified` },
    {
      id: "strength",
      label: "Encryption strength",
      hint: strengthLoading ? "testing…" : strengthError ? "failed" : humanLabel(strength?.overall_grade),
    },
    {
      id: "key-trial",
      label: "Key trial",
      hint: keyTrialLoading ? "testing…" : keyTrialError ? "failed" : humanLabel(keyTrial?.capture_outcome),
    },
    {
      id: "crypto-intel",
      label: "Crypto Intelligence",
      hint: cryptoIntelLoading
        ? "analyzing…"
        : cryptoIntelError
          ? "failed"
          : cryptoIntel
            ? humanLabel(cryptoIntel.confidence)
            : undefined,
    },
    {
      id: "evidence",
      label: "Evidence",
      hint: `${evidence.length} packet${evidence.length === 1 ? "" : "s"}`,
    },
    {
      id: "handshake",
      label: "Handshake timeline",
      hint: `${handshake.length} event${handshake.length === 1 ? "" : "s"}`,
    },
    { id: "packets", label: "Packets", hint: pktNote ?? `${packets.length} in flow` },
    {
      id: "logs",
      label: "Inspect & key-trial log",
      hint: `${workLogs.length} line${workLogs.length === 1 ? "" : "s"}`,
    },
  ];

  return (
    <div>
      <PageHeader
        title="Flow Inspector"
        subtitle={`${flow.flow.src.ip}:${flow.flow.src.port} → ${flow.flow.dst.ip}:${flow.flow.dst.port}`}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setReportOpen((v) => !v)}
              className={cn(
                "inline-flex items-center gap-2 rounded-lg px-3 py-1.5 text-sm transition",
                reportOpen
                  ? "bg-signal/15 text-signal ring-1 ring-signal/40"
                  : "border border-ink-600 bg-ink-900 text-mist-300 hover:bg-ink-800",
              )}
            >
              <FileText className="size-4" />
              Report
            </button>
            {reportOpen
              ? (["txt", "docx", "pdf"] as const).map((fmt) => (
                  <button
                    key={fmt}
                    type="button"
                    disabled={reportBusy}
                    onClick={() => void downloadFlowReport(fmt)}
                    className="rounded-lg border border-ink-600 bg-ink-900 px-3 py-1.5 text-sm uppercase text-mist-300 transition hover:bg-ink-800 disabled:opacity-50"
                  >
                    {fmt}
                  </button>
                ))
              : null}
            {reportNote ? <span className="text-xs text-mist-500">{reportNote}</span> : null}
            <Link to="/sessions" className="text-sm text-mist-300 hover:text-mist-100">
              ← Sessions
            </Link>
          </div>
        }
      />

      <div className="mb-6 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <Stat label="Protocol" value={flowTransportLabel(flow)} />
        <Stat label="Packets" value={flow.packet_count} hint={formatBytes(flow.byte_count)} />
        <Stat label="Latency" value={flow.latency_ms != null ? `${flow.latency_ms.toFixed(1)} ms` : "—"} />
        <Stat label="Risk" value={crypto?.risk_score != null ? crypto.risk_score.toFixed(2) : "—"} hint={`confidence: ${crypto?.confidence ?? "—"}`} />
      </div>

      <div className="mb-6 flex flex-wrap items-center gap-3">
        <CryptoBadge cryptoClass={crypto?.class ?? "UNKNOWN"} />
        <QuantumRiskBadge quantumClass={quantumRiskForFlow(flow)} />
      </div>

      <Panel className="overflow-hidden">
        <div className="flex flex-wrap gap-2 border-b border-ink-600 px-4 py-3">
          {tabs.map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveTab(tab.id)}
              className={cn(
                "rounded-lg px-3 py-1.5 text-sm transition",
                activeTab === tab.id
                  ? "bg-signal/15 text-signal ring-1 ring-signal/40"
                  : "border border-ink-600 bg-ink-900 text-mist-300 hover:bg-ink-800",
              )}
            >
              <span>{tab.label}</span>
              {tab.hint ? (
                <span className="ml-2 text-[11px] text-mist-500">{tab.hint}</span>
              ) : null}
            </button>
          ))}
        </div>

        <div className="p-4">
          {activeTab === "algorithms" ? (
            <div className="grid gap-4 lg:grid-cols-3">
              <AlgoCard title="Key exchange" items={keyExchange} cryptoClass={crypto?.class} />
              <AlgoCard title="Authentication" items={authentication} cryptoClass={crypto?.class} />
              <AlgoCard title="Bulk encryption" items={bulkEncryption} cryptoClass={crypto?.class} />
            </div>
          ) : null}

          {activeTab === "strength" ? (
            <StrengthTestPanel report={strength} loading={strengthLoading} error={strengthError} />
          ) : null}

          {activeTab === "key-trial" ? (
            <KeyTrialPanel report={keyTrial} loading={keyTrialLoading} error={keyTrialError} />
          ) : null}

          {activeTab === "crypto-intel" ? (
            <CryptoIntelPanel report={cryptoIntel} loading={cryptoIntelLoading} error={cryptoIntelError} />
          ) : null}

          {activeTab === "evidence" ? (
            evidence.length === 0 ? (
              <p className="text-sm text-mist-500">No evidence packets recorded.</p>
            ) : (
              <ul className="space-y-3">
                {evidence.map((e) => (
                  <li key={e.id} className="rounded-lg border border-ink-600 bg-ink-900/50 p-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-sm font-medium">{e.summary}</span>
                      <span className="font-mono text-[11px] text-mist-500">
                        {e.kind}
                        {e.packet_number != null ? ` · pkt #${e.packet_number}` : ""} · {e.confidence}
                      </span>
                    </div>
                    {e.fields.length > 0 ? (
                      <dl className="mt-2 space-y-1 font-mono text-[11px] text-mist-300">
                        {e.fields.map((f) => (
                          <div key={f.name} className="flex gap-2">
                            <dt className="text-mist-500">{f.name}</dt>
                            <dd>{f.value}</dd>
                          </div>
                        ))}
                      </dl>
                    ) : null}
                    {e.packet_number != null ? (
                      <button
                        type="button"
                        className="mt-2 text-xs text-hybrid hover:underline"
                        onClick={() => void openPacket(e.packet_number!)}
                      >
                        Open packet #{e.packet_number}
                      </button>
                    ) : null}
                  </li>
                ))}
              </ul>
            )
          ) : null}

          {activeTab === "handshake" ? <HandshakeTimeline events={handshake} /> : null}

          {activeTab === "packets" ? (
            <WiresharkPacketPane
              packets={packets}
              selected={selected}
              onSelect={(num) => void openPacket(num)}
              loading={pktLoading}
              note={pktNote}
            />
          ) : null}

          {activeTab === "logs" ? (
            <ActivityLogPanel logs={workLogs} title="Inspect & key-trial log" />
          ) : null}
        </div>
      </Panel>
    </div>
  );
}

function AlgoCard({
  title,
  items,
  cryptoClass,
}: {
  title: string;
  items: Algorithm[];
  cryptoClass?: string;
}) {
  return (
    <Panel className="p-4">
      <div className="text-[11px] uppercase tracking-[0.14em] text-mist-500">{title}</div>
      <div className="mt-2 flex flex-wrap gap-1.5">
        {items.length === 0 ? (
          <span className="text-sm text-mist-500">
            {emptyAlgoLabel(cryptoClass)}
          </span>
        ) : (
          items.map((a) => (
            <span
              key={a.id || a.name}
              className="inline-flex items-center gap-1.5 rounded-md bg-ink-800 px-2 py-1 font-mono text-xs text-signal"
            >
              {a.name}
              <QuantumRiskBadge
                quantumClass={classifyAlgorithmQuantumRisk(a)}
                className="!px-1.5 !py-0 text-[10px]"
              />
            </span>
          ))
        )}
      </div>
    </Panel>
  );
}
