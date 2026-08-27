import type { KeyTrialReport } from "@pqc-dump/shared";
import { Panel } from "@/components/ui";
import { cn } from "@/lib/utils";

export function KeyTrialPanel({
  report,
  loading,
  error,
}: {
  report: KeyTrialReport | null;
  loading: boolean;
  error: string | null;
}) {
  if (loading) {
    return (
      <Panel className="p-5">
        <div className="flex items-center gap-3">
          <span className="inline-block size-4 animate-spin rounded-full border-2 border-hybrid border-t-transparent" />
          <span className="text-sm text-mist-400">Deriving algorithm-sized keys and testing the capture…</span>
        </div>
      </Panel>
    );
  }

  if (error) {
    return (
      <Panel className="border-danger/40 p-5">
        <p className="text-sm text-danger">Key trial failed: {error}</p>
      </Panel>
    );
  }

  if (!report) return null;

  const outcome =
    report.capture_outcome === "plaintext_visible"
      ? { label: "Plaintext visible", cls: "border-emerald-500/40 bg-emerald-500/10 text-emerald-200" }
      : report.capture_outcome === "ciphertext_holds"
        ? { label: "Ciphertext holds", cls: "border-amber-500/40 bg-amber-500/10 text-amber-100" }
        : { label: "Metadata only", cls: "border-ink-600 bg-ink-900/50 text-mist-300" };

  return (
    <Panel className="overflow-hidden p-0">
      <div className="border-b border-ink-600 bg-ink-900/80 px-5 py-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="font-medium">Synthetic key trial</h2>
            <p className="mt-1 text-xs text-mist-500">
              Working keys are auto-sized from observed algorithms. They are lab material, not TLS
              session secrets — same rule as Wireshark without SSLKEYLOGFILE.
            </p>
          </div>
          <span className={cn("rounded-md border px-2 py-1 font-mono text-[11px]", outcome.cls)}>
            {outcome.label}
          </span>
        </div>
      </div>

      <div className="border-b border-ink-600 px-5 py-4">
        <h3 className="mb-3 text-sm font-medium text-mist-200">Derived keys</h3>
        <ul className="grid gap-2 md:grid-cols-2">
          {(report.keys ?? []).map((k) => (
            <li key={`${k.role}-${k.algorithm}-${k.fingerprint}`} className="rounded-lg border border-ink-600 bg-ink-900/40 p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-sm text-signal">{k.algorithm}</span>
                <span className="text-[10px] uppercase text-mist-500">{k.role}</span>
              </div>
              <dl className="mt-2 grid grid-cols-2 gap-1 font-mono text-[11px] text-mist-300">
                <div>len {k.key_bytes}B</div>
                <div>fp {k.fingerprint}</div>
                {k.nonce_bytes != null ? <div>nonce {k.nonce_bytes}B</div> : null}
                {k.tag_bytes != null ? <div>tag {k.tag_bytes}B</div> : null}
              </dl>
              <p className="mt-2 text-[11px] text-mist-400">{k.construction}</p>
            </li>
          ))}
        </ul>
      </div>

      <div className="grid gap-0 xl:grid-cols-2">
        <div className="border-b border-ink-600 p-5 xl:border-b-0 xl:border-r">
          <h3 className="mb-3 text-sm font-medium text-mist-200">Trial pipeline</h3>
          <ol className="space-y-2">
            {report.steps.map((s) => (
              <li key={s.name} className="flex gap-3 text-sm">
                <span
                  className={cn(
                    "mt-0.5 size-2.5 shrink-0 rounded-full",
                    s.status === "ok" && "bg-emerald-400",
                    s.status === "blocked" && "bg-red-400",
                    s.status === "partial" && "bg-amber-400",
                  )}
                />
                <div>
                  <div className="font-medium text-mist-100">
                    {s.name}
                    <span className="ml-2 font-mono text-[10px] uppercase text-mist-500">{s.status}</span>
                  </div>
                  <p className="text-[12px] text-mist-400">{s.detail}</p>
                </div>
              </li>
            ))}
          </ol>
        </div>
        <div className="p-5">
          <h3 className="mb-3 text-sm font-medium text-mist-200">Capture result</h3>
          {report.recovered_content ? (
            <pre className="max-h-48 overflow-auto whitespace-pre-wrap rounded-lg bg-ink-950/70 p-3 font-mono text-[11px] text-mist-200">
              {report.recovered_content}
            </pre>
          ) : (
            <p className="text-sm text-mist-500">No recoverable application content.</p>
          )}
          <p className="mt-3 text-[11px] text-mist-500">
            Session-key match: {report.session_key_match ? "yes" : "no"} · {new Date(report.tested_at).toLocaleString()}
          </p>
        </div>
      </div>
    </Panel>
  );
}
