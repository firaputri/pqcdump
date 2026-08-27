import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import type { Flow, PacketView } from "@pqc-dump/shared";
import { client } from "@/lib/api";
import { useSessionScope } from "@/lib/session";
import { errText, flowTransportLabel, formatBytes } from "@/lib/utils";
import { CryptoBadge } from "@/components/CryptoBadge";
import { PacketKind } from "@/components/PacketKind";
import { PageHeader, Panel } from "@/components/ui";

/** Session capture detail: Flows, Session packets (PCAPNG), Plaintext recovered. */
export function SessionCaptureDetailPage() {
  const navigate = useNavigate();
  const { sessionId: routeSessionId } = useParams<{ sessionId: string }>();
  const { sessions, setSessionId, refreshSessions } = useSessionScope();
  const sessionId = routeSessionId ?? null;
  const [flows, setFlows] = useState<Flow[]>([]);
  const [packets, setPackets] = useState<PacketView[]>([]);
  const [plainPackets, setPlainPackets] = useState<PacketView[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [pktError, setPktError] = useState<string | null>(null);
  const [flowSearch, setFlowSearch] = useState("");

  useEffect(() => {
    void refreshSessions();
  }, [refreshSessions]);

  useEffect(() => {
    if (!sessionId) return;
    setSessionId(sessionId);
  }, [sessionId, setSessionId]);

  useEffect(() => {
    if (!sessionId) {
      setFlows([]);
      setPackets([]);
      setPlainPackets([]);
      return;
    }
    setError(null);
    setPktError(null);
    void client
      .flows(sessionId)
      .then(setFlows)
      .catch((e) => {
        setFlows([]);
        setError(errText(e));
      });
    void client
      .sessionPackets(sessionId, 120)
      .then(setPackets)
      .catch((e) => {
        setPackets([]);
        setPktError(errText(e));
      });
    void client
      .sessionPlaintext(sessionId, 60)
      .then(setPlainPackets)
      .catch(() => setPlainPackets([]));
  }, [sessionId]);

  const active = sessions.find((s) => s.id === sessionId);

  const visibleFlows = useMemo(() => {
    const q = flowSearch.trim().toLowerCase();
    if (!q) return flows;
    return flows.filter((f) => {
      const label = [
        f.service_name ?? "",
        f.flow.protocol,
        flowTransportLabel(f),
        f.flow.src.ip,
        f.flow.dst.ip,
        String(f.flow.src.port),
        String(f.flow.dst.port),
        f.crypto.class,
        `${f.flow.src.ip}:${f.flow.src.port}`,
        `${f.flow.dst.ip}:${f.flow.dst.port}`,
      ]
        .join(" ")
        .toLowerCase();
      return label.includes(q);
    });
  }, [flows, flowSearch]);

  const plaintextHits = useMemo(() => {
    const hits: {
      key: string;
      packet?: number;
      source: string;
      flow?: string;
      text: string;
    }[] = [];
    const seen = new Set<string>();

    const push = (hit: (typeof hits)[number]) => {
      const norm = hit.text.replace(/\s+/g, " ").trim();
      if (!norm) return;
      const dedupe = `${hit.packet ?? ""}|${norm.toLowerCase()}`;
      if (seen.has(dedupe)) return;
      seen.add(dedupe);
      hits.push({ ...hit, text: hit.text.trim() });
    };

    for (const p of plainPackets) {
      const text = p.content_text?.trim();
      if (!text) continue;
      push({
        key: `plain-${p.number}`,
        packet: p.number,
        source: p.protocol || "packet",
        flow: `${p.src} → ${p.dst}`,
        text,
      });
    }

    const richNums = new Set(plainPackets.map((p) => p.number));

    for (const p of packets) {
      if (richNums.has(p.number)) continue;
      if (p.content_kind !== "plaintext") continue;
      const text = p.content_text?.trim() || p.summary;
      push({
        key: `pkt-${p.number}`,
        packet: p.number,
        source: p.protocol || "packet",
        text,
      });
    }

    for (const f of flows) {
      const label = `${f.flow.src.ip}:${f.flow.src.port} → ${f.flow.dst.ip}:${f.flow.dst.port}`;
      for (const e of f.crypto.evidence) {
        const kind = String(e.kind).toLowerCase();
        const clear =
          kind.includes("cleartext") ||
          f.crypto.class === "UNENCRYPTED" ||
          e.fields.some((field) => /http|dns|ssdp|mdns|banner|uri/i.test(field.name));
        if (!clear) continue;
        const extra = e.fields.map((field) => `${field.name}: ${field.value}`).join("\n");
        push({
          key: `ev-${e.id}`,
          packet: e.packet_number ?? undefined,
          source: flowTransportLabel(f),
          flow: label,
          text: extra ? `${e.summary}\n${extra}` : e.summary,
        });
      }
    }

    return hits;
  }, [packets, plainPackets, flows]);

  if (!sessionId) {
    return (
      <div>
        <PageHeader title="Session" />
        <Panel className="p-6 text-sm text-mist-500">Missing session id.</Panel>
        <Link to="/sessions" className="mt-4 inline-block text-sm text-hybrid hover:underline">
          ← Back to sessions
        </Link>
      </div>
    );
  }

  return (
    <div>
      <PageHeader
        title={active?.name ?? "Session"}
        subtitle="Flows, Session packets (PCAPNG), and Plaintext recovered for this capture."
        actions={
          <Link to="/sessions" className="text-sm text-mist-300 hover:text-mist-100">
            ← Back to sessions
          </Link>
        }
      />

      {error ? (
        <Panel className="mb-4 border-danger/40 p-3 text-sm text-danger">{error}</Panel>
      ) : null}

      <div className="mb-6 grid gap-6 xl:grid-cols-2">
        <Panel className="overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-ink-600 px-4 py-3">
            <div className="text-sm font-medium">
              Flows {active ? `· ${active.name}` : ""}
            </div>
            <input
              type="search"
              value={flowSearch}
              onChange={(e) => setFlowSearch(e.target.value)}
              className="w-full min-w-[140px] max-w-xs rounded-lg border border-ink-600 bg-ink-900 px-2 py-1.5 font-mono text-xs text-mist-100 placeholder:text-mist-500 sm:w-48"
              placeholder="Search flows…"
            />
          </div>
          <div className="max-h-[420px] overflow-auto">
            <table className="w-full text-left text-sm">
              <thead className="sticky top-0 bg-ink-800/95 text-[11px] uppercase tracking-wider text-mist-500">
                <tr>
                  <th className="px-4 py-2">Flow</th>
                  <th className="px-2 py-2">Class</th>
                  <th className="px-2 py-2">Pkts</th>
                  <th className="px-4 py-2">Size</th>
                </tr>
              </thead>
              <tbody>
                {flows.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="px-4 py-8 text-center text-mist-500">
                      No flows in this session.
                    </td>
                  </tr>
                ) : visibleFlows.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="px-4 py-8 text-center text-mist-500">
                      No flows match your search.
                    </td>
                  </tr>
                ) : (
                  visibleFlows.map((f) => (
                    <tr
                      key={f.id}
                      role="link"
                      tabIndex={0}
                      aria-label={`Open flow ${flowTransportLabel(f)}`}
                      className="cursor-pointer border-t border-ink-700 transition-colors hover:bg-ink-800/50"
                      onClick={() => navigate(`/sessions/${f.id}`, { state: { flow: f } })}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          navigate(`/sessions/${f.id}`, { state: { flow: f } });
                        }
                      }}
                    >
                      <td className="px-4 py-2.5">
                        <div className="font-medium text-hybrid">
                          {flowTransportLabel(f)}
                        </div>
                        <div className="font-mono text-[11px] text-mist-500">
                          {f.flow.src.ip}:{f.flow.src.port} → {f.flow.dst.ip}:{f.flow.dst.port}
                        </div>
                      </td>
                      <td className="px-2 py-2.5">
                        <CryptoBadge cryptoClass={f.crypto.class} />
                      </td>
                      <td className="px-2 py-2.5">{f.packet_count}</td>
                      <td className="px-4 py-2.5">{formatBytes(f.byte_count)}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </Panel>

        <Panel className="overflow-hidden">
          <div className="border-b border-ink-600 px-4 py-3 text-sm font-medium">
            Session packets (PCAPNG)
            {packets.some((p) => p.content_kind === "plaintext")
              ? ` · ${packets.filter((p) => p.content_kind === "plaintext").length} plaintext`
              : ""}
          </div>
          {pktError ? (
            <p className="border-b border-ink-700 px-4 py-2 text-xs text-warn">{pktError}</p>
          ) : null}
          <ul className="max-h-[420px] space-y-1 overflow-auto p-3 font-mono text-[11px] text-mist-300">
            {packets.length === 0 ? (
              <li className="text-mist-500">No packets in PCAPNG.</li>
            ) : (
              packets.map((p) => (
                <li key={`${p.number}-${p.summary}`} className="rounded bg-ink-900/60 px-2 py-1">
                  <span className="text-signal">#{p.number}</span>{" "}
                  <PacketKind kind={p.content_kind} /> {p.summary}
                  {p.content_kind === "plaintext" && p.content_text ? (
                    <div className="mt-0.5 whitespace-pre-wrap text-emerald-300/90">
                      plain: {p.content_text}
                    </div>
                  ) : null}
                </li>
              ))
            )}
          </ul>
        </Panel>
      </div>

      <Panel className="overflow-hidden">
        <div className="flex items-center justify-between border-b border-ink-600 px-4 py-3">
          <div className="text-sm font-medium">
            Plaintext recovered
            {plaintextHits.length ? ` · ${plaintextHits.length}` : ""}
          </div>
        </div>
        <ul className="max-h-[360px] space-y-2 overflow-auto p-3">
          {plaintextHits.length === 0 ? (
            <li className="text-sm text-mist-500">
              No cleartext application data in this session. Encrypted payloads stay ciphertext.
            </li>
          ) : (
            plaintextHits.map((h) => (
              <li key={h.key} className="rounded-lg border border-emerald-500/20 bg-emerald-500/5 px-3 py-2">
                <div className="mb-1 flex flex-wrap items-center gap-2 font-mono text-[11px] text-mist-500">
                  {h.packet != null ? <span className="text-signal">#{h.packet}</span> : null}
                  <span>{h.source}</span>
                  {h.flow ? <span className="text-mist-400">{h.flow}</span> : null}
                </div>
                <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all font-mono text-[12px] leading-5 text-emerald-100">
                  {h.text}
                </pre>
              </li>
            ))
          )}
        </ul>
      </Panel>
    </div>
  );
}
