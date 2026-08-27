import type { CryptoIntelligenceResult, IntelAlgorithmRef } from "@pqc-dump/shared";
import { Panel } from "@/components/ui";
import { cn } from "@/lib/utils";

function confCls(c: string): string {
  switch (c) {
    case "HIGH":
      return "border-emerald-500/40 bg-emerald-500/10 text-emerald-200";
    case "MEDIUM":
      return "border-sky-500/40 bg-sky-500/10 text-sky-100";
    case "LOW":
      return "border-amber-500/40 bg-amber-500/10 text-amber-100";
    default:
      return "border-ink-600 bg-ink-900/50 text-mist-300";
  }
}

function AlgoChips({ title, items }: { title: string; items: IntelAlgorithmRef[] }) {
  return (
    <div>
      <div className="mb-2 text-[11px] uppercase tracking-[0.14em] text-mist-500">{title}</div>
      <div className="flex flex-wrap gap-1.5">
        {items.length === 0 ? (
          <span className="text-sm text-mist-500">None annotated</span>
        ) : (
          items.map((a) => (
            <span
              key={`${a.role}-${a.id}`}
              className="rounded-md bg-ink-800 px-2 py-1 font-mono text-xs text-signal"
              title={`${a.family} · ${a.category}`}
            >
              {a.name}
            </span>
          ))
        )}
      </div>
    </div>
  );
}

export function CryptoIntelPanel({
  report,
  loading,
  error,
}: {
  report: CryptoIntelligenceResult | null;
  loading: boolean;
  error: string | null;
}) {
  if (loading) {
    return (
      <Panel className="p-5">
        <div className="flex items-center gap-3">
          <span className="inline-block size-4 animate-spin rounded-full border-2 border-hybrid border-t-transparent" />
          <span className="text-sm text-mist-400">Running Crypto Intelligence (annotate-only)…</span>
        </div>
      </Panel>
    );
  }

  if (error) {
    return (
      <Panel className="border-danger/40 p-5">
        <p className="text-sm text-danger">Crypto Intelligence failed: {error}</p>
        <p className="mt-2 text-xs text-mist-500">
          Primary classification is unchanged. Existing capture and flow views remain available.
        </p>
      </Panel>
    );
  }

  if (!report) return null;

  if (!report.enabled) {
    return (
      <Panel className="p-5">
        <h2 className="font-medium">Crypto Intelligence disabled</h2>
        <p className="mt-2 text-sm text-mist-400">
          Set <span className="font-mono text-mist-200">CRYPTO_INTELLIGENCE_ENABLED=true</span> on the
          API and restart. Primary Flow classification is unaffected either way.
        </p>
      </Panel>
    );
  }

  return (
    <Panel className="overflow-hidden p-0">
      <div className="border-b border-ink-600 bg-ink-900/80 px-5 py-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="font-medium">Crypto Intelligence</h2>
            <p className="mt-1 text-xs text-mist-500">
              Additive annotation only — does not overwrite primary class ({report.primary_class}).
              Decryption: {report.decryption_status}.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <span className={cn("rounded-md border px-2 py-1 font-mono text-[11px]", confCls(report.confidence))}>
              {report.confidence}
            </span>
            <span className="rounded-md border border-ink-600 bg-ink-900/50 px-2 py-1 font-mono text-[11px] text-mist-300">
              {report.encryption_state}
            </span>
          </div>
        </div>
        <dl className="mt-3 grid gap-2 font-mono text-[11px] text-mist-400 sm:grid-cols-2 lg:grid-cols-4">
          <div>
            Protocol <span className="text-mist-200">{report.protocol ?? "—"}</span>
          </div>
          <div>
            Handshake <span className="text-mist-200">{report.handshake_status}</span>
          </div>
          <div>
            Engine <span className="text-mist-200">v{report.engine_version}</span>
          </div>
          <div>
            KB <span className="text-mist-200">v{report.knowledge_base_version}</span>
          </div>
        </dl>
      </div>

      {report.confidence_reasons.length > 0 ? (
        <div className="border-b border-ink-600 px-5 py-3">
          <h3 className="mb-2 text-sm font-medium text-mist-200">Confidence reasons</h3>
          <ul className="list-inside list-disc space-y-1 text-xs text-mist-400">
            {report.confidence_reasons.map((r) => (
              <li key={r}>{r}</li>
            ))}
          </ul>
        </div>
      ) : null}

      <div className="grid gap-4 border-b border-ink-600 px-5 py-4 lg:grid-cols-2">
        <AlgoChips title="Key exchange" items={report.key_exchange} />
        <AlgoChips title="Bulk encryption" items={report.bulk_encryption} />
        <AlgoChips title="Authentication" items={report.authentication} />
        <AlgoChips title="PQC algorithms" items={report.pqc_algorithms} />
      </div>

      <div className="border-b border-ink-600 px-5 py-4">
        <h3 className="mb-3 text-sm font-medium text-mist-200">Fingerprints</h3>
        {report.fingerprints.length === 0 ? (
          <p className="text-sm text-mist-500">No fingerprint matches.</p>
        ) : (
          <ul className="space-y-2">
            {report.fingerprints.map((fp) => (
              <li
                key={fp.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-ink-600 bg-ink-900/40 px-3 py-2"
              >
                <div>
                  <span className="font-mono text-sm text-signal">{fp.name}</span>
                  <span className="ml-2 font-mono text-[11px] text-mist-500">{fp.id}</span>
                </div>
                <div className="flex gap-2 font-mono text-[11px]">
                  <span className="text-mist-400">{fp.status}</span>
                  <span className={cn("rounded border px-1.5 py-0.5", confCls(fp.confidence))}>
                    {fp.confidence}
                  </span>
                </div>
              </li>
            ))}
          </ul>
        )}
        {report.candidate_fingerprint_id ? (
          <p className="mt-3 text-xs text-amber-200/90">
            Unverified candidate:{" "}
            <span className="font-mono">{report.candidate_fingerprint_id}</span>
          </p>
        ) : null}
      </div>

      {report.handshake_timeline.length > 0 ? (
        <div className="border-b border-ink-600 px-5 py-4">
          <h3 className="mb-3 text-sm font-medium text-mist-200">Handshake intel</h3>
          <ol className="space-y-1 font-mono text-[11px] text-mist-300">
            {report.handshake_timeline.map((h) => (
              <li key={`${h.seq}-${h.message}`}>
                {h.seq}. {h.message}
                {h.packet_number != null ? ` · pkt #${h.packet_number}` : ""} · {h.state}
              </li>
            ))}
          </ol>
        </div>
      ) : null}

      <div className="px-5 py-4">
        <h3 className="mb-3 text-sm font-medium text-mist-200">Evidence</h3>
        {report.evidence.length === 0 ? (
          <p className="text-sm text-mist-500">No intel evidence items.</p>
        ) : (
          <ul className="space-y-2">
            {report.evidence.map((e) => (
              <li key={e.id} className="rounded-lg border border-ink-600 bg-ink-900/40 p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-sm">{e.summary}</span>
                  <span className="font-mono text-[11px] text-mist-500">
                    {e.provenance}
                    {e.packet_number != null ? ` · pkt #${e.packet_number}` : ""} · {e.confidence}
                  </span>
                </div>
              </li>
            ))}
          </ul>
        )}
        <p className="mt-4 text-[11px] text-mist-500">{report.decryption_reason}</p>
      </div>
    </Panel>
  );
}
