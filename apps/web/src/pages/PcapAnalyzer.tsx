import { useMemo, useRef, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { FileUp, Loader2 } from "lucide-react";
import type { Flow, Session } from "@pqc-dump/shared";
import { client, type PcapImportSummary } from "@/lib/api";
import { useSessionScope } from "@/lib/session";
import { CryptoBadge } from "@/components/CryptoBadge";
import { PageHeader, Panel, Stat } from "@/components/ui";
import { errText, flowTransportLabel, formatAlgorithmCell, formatBytes } from "@/lib/utils";

function isAllowedPcapName(name: string): boolean {
  const lower = name.toLowerCase();
  return lower.endsWith(".pcapng") || lower.endsWith(".pcap");
}

export function PcapAnalyzerPage() {
  const navigate = useNavigate();
  const { setSessionId, refreshSessions } = useSessionScope();
  const inputRef = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [sessionName, setSessionName] = useState("");
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [session, setSession] = useState<Session | null>(null);
  const [summary, setSummary] = useState<PcapImportSummary | null>(null);
  const [flows, setFlows] = useState<Flow[]>([]);
  const [selectedFlowId, setSelectedFlowId] = useState<string | null>(null);

  const selected = useMemo(
    () => flows.find((f) => f.id === selectedFlowId) ?? null,
    [flows, selectedFlowId],
  );

  function pickFile(next: File | null) {
    setError(null);
    setSession(null);
    setSummary(null);
    setFlows([]);
    setSelectedFlowId(null);
    if (!next) {
      setFile(null);
      return;
    }
    if (!isAllowedPcapName(next.name)) {
      setFile(null);
      setError("Only .pcap and .pcapng files from Wireshark are supported.");
      return;
    }
    if (next.size === 0) {
      setFile(null);
      setError("The selected file is empty.");
      return;
    }
    if (next.size > 512 * 1024 * 1024) {
      setFile(null);
      setError("File exceeds the 512 MB limit.");
      return;
    }
    setFile(next);
    if (!sessionName.trim()) {
      setSessionName(`PCAP Import · ${next.name}`);
    }
  }

  async function runImport() {
    if (!file || busy) return;
    setBusy(true);
    setError(null);
    setProgress(8);
    const tick = window.setInterval(() => {
      setProgress((p) => (p >= 92 ? p : p + Math.max(1, Math.round((92 - p) * 0.04))));
    }, 400);
    try {
      const result = await client.importPcap(file, sessionName || undefined);
      setProgress(100);
      setSession(result.session);
      setSummary(result.summary);
      setFlows(result.flows);
      setSelectedFlowId(result.flows[0]?.id ?? null);
      setSessionId(result.session.id);
      await refreshSessions();
    } catch (e) {
      setError(errText(e));
      setProgress(0);
    } finally {
      window.clearInterval(tick);
      setBusy(false);
    }
  }

  return (
    <div>
      <PageHeader
        title="PCAP Analyzer"
        subtitle="Import a Wireshark .pcap / .pcapng offline. Uses the same classification engine as Live Capture — no new capture is started."
      />

      {error ? (
        <Panel className="mb-4 border-danger/40 p-3 text-sm text-danger">{error}</Panel>
      ) : null}

      <Panel className="mb-6 p-5">
        <div className="flex flex-wrap items-end gap-4">
          <div className="min-w-[16rem] flex-1">
            <label className="text-[11px] uppercase tracking-wider text-mist-500">
              Capture file
            </label>
            <div className="mt-1 flex flex-wrap items-center gap-2">
              <button
                type="button"
                className="inline-flex items-center gap-2 rounded-lg border border-ink-600 bg-ink-800 px-3 py-2 text-sm text-mist-100 hover:bg-ink-700"
                onClick={() => inputRef.current?.click()}
                disabled={busy}
              >
                <FileUp className="size-4 text-signal" />
                Choose .pcap / .pcapng
              </button>
              <input
                ref={inputRef}
                type="file"
                accept=".pcap,.pcapng,application/vnd.tcpdump.pcap,application/pcapng"
                className="hidden"
                onChange={(e) => pickFile(e.target.files?.[0] ?? null)}
              />
              <span className="text-sm text-mist-400">
                {file ? `${file.name} · ${formatBytes(file.size)}` : "No file selected"}
              </span>
            </div>
          </div>
          <div className="min-w-[14rem] flex-1">
            <label className="text-[11px] uppercase tracking-wider text-mist-500">
              Session name (optional)
            </label>
            <input
              className="mt-1 w-full rounded-lg border border-ink-600 bg-ink-900 px-3 py-2 text-sm"
              value={sessionName}
              disabled={busy}
              placeholder="PCAP Import · filename"
              onChange={(e) => setSessionName(e.target.value)}
            />
          </div>
          <button
            type="button"
            className="inline-flex items-center gap-2 rounded-lg bg-signal/20 px-4 py-2 text-sm font-medium text-signal hover:bg-signal/30 disabled:opacity-50"
            disabled={!file || busy}
            onClick={() => void runImport()}
          >
            {busy ? <Loader2 className="size-4 animate-spin" /> : null}
            {busy ? "Analyzing…" : "Import & analyze"}
          </button>
        </div>

        {busy ? (
          <div className="mt-4">
            <div className="mb-1 flex justify-between text-[11px] text-mist-500">
              <span>Parsing packets and classifying flows (offline)…</span>
              <span>{progress}%</span>
            </div>
            <div className="h-2 overflow-hidden rounded-full bg-ink-800">
              <div
                className="h-full rounded-full bg-signal/70 transition-[width] duration-300"
                style={{ width: `${progress}%` }}
              />
            </div>
          </div>
        ) : null}
      </Panel>

      {summary && session ? (
        <>
          <div className="mb-6 grid gap-3 sm:grid-cols-2 xl:grid-cols-4 2xl:grid-cols-7">
            <Stat label="Packets" value={summary.packet_count} />
            <Stat label="Flows" value={summary.flow_count} />
            <Stat label="PQC" value={summary.pqc} />
            <Stat label="Hybrid" value={summary.hybrid} />
            <Stat label="Classical" value={summary.classical} />
            <Stat label="Unencrypted" value={summary.unencrypted} />
            <Stat label="Unknown" value={summary.unknown} />
          </div>

          <Panel className="mb-4 p-3 text-sm text-mist-400">
            Saved as new session <span className="text-mist-200">{session.name}</span>
            {session.capture_source ? (
              <>
                {" "}
                · source <span className="text-mist-200">{session.capture_source}</span>
              </>
            ) : null}
            . Existing live sessions were not modified.
          </Panel>

          <div className="grid gap-6 xl:grid-cols-2">
            <Panel className="overflow-hidden">
              <div className="border-b border-ink-600 px-4 py-3 text-sm font-medium">Flows</div>
              <div className="max-h-[520px] overflow-auto">
                <table className="w-full text-left text-sm">
                  <thead className="sticky top-0 bg-ink-800/95 text-[11px] uppercase tracking-wider text-mist-500">
                    <tr>
                      <th className="px-4 py-2">Flow</th>
                      <th className="px-2 py-2">Class</th>
                      <th className="px-2 py-2">Crypto</th>
                      <th className="px-2 py-2">Pkts</th>
                      <th className="px-4 py-2" />
                    </tr>
                  </thead>
                  <tbody>
                    {flows.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="px-4 py-8 text-center text-mist-500">
                          No flows found in this capture.
                        </td>
                      </tr>
                    ) : (
                      flows.map((f) => (
                        <tr
                          key={f.id}
                          role="link"
                          tabIndex={0}
                          aria-label={`Inspect flow ${flowTransportLabel(f)}`}
                          className={`cursor-pointer border-t border-ink-700 transition-colors hover:bg-ink-800/50 ${
                            selectedFlowId === f.id ? "bg-ink-800/70" : ""
                          }`}
                          onClick={() => {
                            setSelectedFlowId(f.id);
                            navigate(`/sessions/${f.id}`, { state: { flow: f } });
                          }}
                          onKeyDown={(e) => {
                            if (e.key === "Enter" || e.key === " ") {
                              e.preventDefault();
                              setSelectedFlowId(f.id);
                              navigate(`/sessions/${f.id}`, { state: { flow: f } });
                            }
                          }}
                        >
                          <td className="px-4 py-2.5">
                            <div className="font-medium">{flowTransportLabel(f)}</div>
                            <div className="font-mono text-[11px] text-mist-500">
                              {f.flow.src.ip}:{f.flow.src.port} → {f.flow.dst.ip}:{f.flow.dst.port}
                            </div>
                          </td>
                          <td className="px-2 py-2.5">
                            <CryptoBadge cryptoClass={f.crypto.class} />
                          </td>
                          <td className="max-w-[10rem] truncate px-2 py-2.5 font-mono text-[11px] text-mist-400">
                            {formatAlgorithmCell(f)}
                          </td>
                          <td className="px-2 py-2.5">{f.packet_count}</td>
                          <td className="px-4 py-2.5 text-right">
                            <span className="text-hybrid">Inspect</span>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </Panel>

            <Panel className="overflow-hidden">
              <div className="border-b border-ink-600 px-4 py-3 text-sm font-medium">
                Flow detail
                {selected ? ` · ${flowTransportLabel(selected)}` : ""}
              </div>
              {!selected ? (
                <p className="p-6 text-sm text-mist-500">Select a flow to preview evidence.</p>
              ) : (
                <div className="space-y-4 p-4 text-sm">
                  <dl className="grid grid-cols-2 gap-3">
                    <div>
                      <dt className="text-[11px] uppercase text-mist-500">Source</dt>
                      <dd className="font-mono text-mist-200">
                        {selected.flow.src.ip}:{selected.flow.src.port}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-[11px] uppercase text-mist-500">Destination</dt>
                      <dd className="font-mono text-mist-200">
                        {selected.flow.dst.ip}:{selected.flow.dst.port}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-[11px] uppercase text-mist-500">Protocol</dt>
                      <dd>{selected.flow.protocol}</dd>
                    </div>
                    <div>
                      <dt className="text-[11px] uppercase text-mist-500">Confidence</dt>
                      <dd className="capitalize">{selected.crypto.confidence ?? "—"}</dd>
                    </div>
                    <div>
                      <dt className="text-[11px] uppercase text-mist-500">Key exchange</dt>
                      <dd className="font-mono text-xs text-mist-300">
                        {selected.crypto.key_exchange.length
                          ? selected.crypto.key_exchange.map((a) => a.name).join(", ")
                          : "Evidence not available"}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-[11px] uppercase text-mist-500">Authentication</dt>
                      <dd className="font-mono text-xs text-mist-300">
                        {selected.crypto.authentication.length
                          ? selected.crypto.authentication.map((a) => a.name).join(", ")
                          : "Evidence not available"}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-[11px] uppercase text-mist-500">Bulk encryption</dt>
                      <dd className="font-mono text-xs text-mist-300">
                        {selected.crypto.bulk_encryption.length
                          ? selected.crypto.bulk_encryption.map((a) => a.name).join(", ")
                          : "Evidence not available"}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-[11px] uppercase text-mist-500">Packets</dt>
                      <dd>{selected.packet_count}</dd>
                    </div>
                  </dl>
                  <div>
                    <div className="mb-1 text-[11px] uppercase text-mist-500">Evidence</div>
                    {selected.crypto.evidence.length === 0 ? (
                      <p className="text-mist-500">Evidence not available in this capture.</p>
                    ) : (
                      <ul className="max-h-40 space-y-1 overflow-auto font-mono text-[11px] text-mist-400">
                        {selected.crypto.evidence.slice(0, 12).map((e) => (
                          <li key={e.id} className="rounded bg-ink-900/60 px-2 py-1">
                            {e.summary}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                  <Link
                    className="inline-flex text-hybrid hover:underline"
                    to={`/sessions/${selected.id}`}
                    state={{ flow: selected }}
                  >
                    Open in Flow Inspector →
                  </Link>
                </div>
              )}
            </Panel>
          </div>
        </>
      ) : null}
    </div>
  );
}
