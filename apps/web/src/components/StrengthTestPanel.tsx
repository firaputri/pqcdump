import type {
  EncryptionStrengthReport,
  StrengthTier,
} from "@pqc-dump/shared";
import { STRENGTH_TIER_COLORS } from "@pqc-dump/shared";
import { Panel } from "@/components/ui";
import { cn } from "@/lib/utils";

const TIER_LABELS: Record<StrengthTier, string> = {
  critical: "Critical",
  weak: "Weak",
  moderate: "Moderate",
  strong: "Strong",
  quantum_safe: "Quantum-safe",
};

export function StrengthTestPanel({
  report,
  loading,
  error,
}: {
  report: EncryptionStrengthReport | null;
  loading: boolean;
  error: string | null;
}) {
  if (loading) {
    return (
      <Panel className="p-5">
        <div className="flex items-center gap-3">
          <span className="inline-block size-4 animate-spin rounded-full border-2 border-hybrid border-t-transparent" />
          <span className="text-sm text-mist-400">Running encryption strength test…</span>
        </div>
      </Panel>
    );
  }

  if (error) {
    return (
      <Panel className="border-danger/40 p-5">
        <p className="text-sm text-danger">Strength test failed: {error}</p>
      </Panel>
    );
  }

  if (!report) return null;

  const overallScore = Number(report.overall_score ?? 0);
  const scoreColor =
    overallScore >= 82
      ? STRENGTH_TIER_COLORS.quantum_safe
      : overallScore >= 62
        ? STRENGTH_TIER_COLORS.strong
        : overallScore >= 48
          ? STRENGTH_TIER_COLORS.moderate
          : overallScore >= 25
            ? STRENGTH_TIER_COLORS.weak
            : STRENGTH_TIER_COLORS.critical;

  return (
    <Panel className="overflow-hidden p-0">
      <div className="border-b border-ink-600 bg-ink-900/80 px-5 py-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="font-medium">Encryption Strength Test</h2>
              <span className="rounded-md bg-ink-800 px-2 py-0.5 font-mono text-[10px] text-mist-400">
                {report.engine_mode}
              </span>
              {report.ai_ready ? (
                <span className="rounded-md border border-hybrid/30 bg-hybrid/10 px-2 py-0.5 text-[10px] text-hybrid">
                  AI-ready output
                </span>
              ) : null}
            </div>
            <p className="mt-1 text-xs text-mist-500">
              Automated analysis from observed algorithms, handshake evidence, and packet metadata.
            </p>
          </div>
          <div className="flex items-center gap-4">
            <div className="text-right">
              <div
                className="font-mono text-3xl font-bold tabular-nums"
                style={{ color: scoreColor }}
              >
                {overallScore.toFixed(1)}
              </div>
              <div className="text-[11px] uppercase tracking-wider text-mist-500">Score / 100</div>
            </div>
            <div
              className="flex size-14 items-center justify-center rounded-xl border font-mono text-xl font-bold"
              style={{
                color: scoreColor,
                borderColor: `${scoreColor}55`,
                background: `${scoreColor}18`,
              }}
            >
              {report.overall_grade}
            </div>
          </div>
        </div>
        <div className="mt-3 h-2 overflow-hidden rounded-full bg-ink-800">
          <div
            className="h-full rounded-full transition-all duration-500"
            style={{ width: `${Math.max(0, Math.min(100, overallScore))}%`, background: scoreColor }}
          />
        </div>
        {report.weakest_link ? (
          <p className="mt-2 font-mono text-[11px] text-mist-400">
            Weakest link: <span className="text-mist-200">{report.weakest_link}</span>
          </p>
        ) : null}
      </div>

      {report.stages?.length ? (
        <div className="border-b border-ink-600 px-5 py-4">
          <h3 className="mb-3 text-sm font-medium text-mist-200">Inspection pipeline</h3>
          <ol className="space-y-2">
            {report.stages.map((s) => (
              <li key={s.step} className="flex gap-3 text-sm">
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
                    {s.step}. {s.name}
                    <span className="ml-2 font-mono text-[10px] uppercase text-mist-500">
                      {s.status}
                    </span>
                  </div>
                  <p className="text-[12px] text-mist-400">{s.detail}</p>
                </div>
              </li>
            ))}
          </ol>
          <div
            className={cn(
              "mt-3 rounded-lg border px-3 py-2 font-mono text-[12px]",
              report.content_outcome === "plaintext"
                ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-200"
                : report.content_outcome === "ciphertext"
                  ? "border-amber-500/40 bg-amber-500/10 text-amber-100"
                  : "border-ink-600 bg-ink-900/50 text-mist-400",
            )}
          >
            {report.content_outcome === "plaintext" ? "Plaintext recovered: " : null}
            {report.content_outcome === "ciphertext" ? "Remains cipher: " : null}
            {report.content_preview ?? report.content_outcome}
          </div>
        </div>
      ) : null}

      {report.factors?.length ? (
        <div className="border-b border-ink-600 px-5 py-4">
          <h3 className="mb-3 text-sm font-medium text-mist-200">Dynamic score factors</h3>
          <ul className="space-y-2">
            {report.factors.map((f) => (
              <li key={f.name}>
                <div className="mb-0.5 flex justify-between gap-2 text-[11px]">
                  <span className="text-mist-200">
                    {f.name}{" "}
                    <span className="text-mist-500">×{(f.weight * 100).toFixed(0)}%</span>
                  </span>
                  <span className="font-mono text-mist-300">{f.score.toFixed(0)}</span>
                </div>
                <div className="h-1.5 overflow-hidden rounded-full bg-ink-800">
                  <div
                    className="h-full rounded-full bg-hybrid/80"
                    style={{ width: `${Math.max(2, Math.min(100, f.score))}%` }}
                  />
                </div>
                <p className="mt-0.5 text-[10px] text-mist-500">{f.note}</p>
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      <div className="grid gap-0 xl:grid-cols-2">
        <div className="border-b border-ink-600 p-5 xl:border-b-0 xl:border-r">
          <h3 className="mb-3 text-sm font-medium text-mist-200">Algorithm findings</h3>
          {report.findings?.length ? (
            <ul className="space-y-2">
              {report.findings.map((f) => (
                <li
                  key={`${f.role}-${f.algorithm}`}
                  className="rounded-lg border border-ink-600 bg-ink-900/40 p-3"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-sm text-signal">{f.algorithm}</span>
                      <TierBadge tier={f.tier} />
                      <span className="text-[10px] uppercase text-mist-500">{f.role}</span>
                    </div>
                    <span className="font-mono text-xs text-mist-300">{f.score.toFixed(0)} pts</span>
                  </div>
                  <div className="mt-1 flex flex-wrap gap-2 text-[10px] text-mist-500">
                    {f.quantum_vulnerable ? (
                      <span className="text-amber-400/90">Quantum-vulnerable</span>
                    ) : (
                      <span className="text-emerald-400/90">Quantum-resistant</span>
                    )}
                    {f.effective_bits != null ? (
                      <span>~{f.effective_bits}-bit effective</span>
                    ) : null}
                  </div>
                  {f.notes?.length ? (
                    <ul className="mt-2 space-y-0.5 text-[11px] text-mist-400">
                      {f.notes.map((n) => (
                        <li key={n}>• {n}</li>
                      ))}
                    </ul>
                  ) : null}
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-mist-500">No algorithms to score.</p>
          )}
        </div>

        <div className="p-5">
          <h3 className="mb-3 text-sm font-medium text-mist-200">Context & recommendations</h3>
          <dl className="mb-4 grid grid-cols-2 gap-2 text-[11px]">
            <Ctx label="Packets" value={String(report.context?.packet_count ?? 0)} />
            <Ctx label="Evidence" value={String(report.context?.evidence_count ?? 0)} />
            <Ctx label="Handshake" value={String(report.context?.handshake_events ?? 0)} />
            <Ctx label="Confidence" value={report.context?.confidence ?? "—"} />
            <Ctx label="Service" value={report.context?.service ?? "—"} />
            <Ctx label="Protocol" value={report.context?.protocol ?? "—"} />
          </dl>
          <ul className="space-y-2">
            {(report.recommendations ?? []).map((r) => (
              <li
                key={r}
                className="rounded-md border border-ink-600/80 bg-ink-900/30 px-3 py-2 text-sm text-mist-300"
              >
                {r}
              </li>
            ))}
          </ul>
          <p className="mt-4 text-[10px] text-mist-600">
            Engine v{report.engine_version} · tested {new Date(report.tested_at).toLocaleString()} ·
            future AI module can plug into the same report schema.
          </p>
        </div>
      </div>
    </Panel>
  );
}

function TierBadge({ tier }: { tier: StrengthTier }) {
  const color = STRENGTH_TIER_COLORS[tier];
  return (
    <span
      className={cn("rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase")}
      style={{ color, background: `${color}22`, border: `1px solid ${color}44` }}
    >
      {TIER_LABELS[tier]}
    </span>
  );
}

function Ctx({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-md bg-ink-900/50 px-2 py-1.5">
      <dt className="text-mist-500">{label}</dt>
      <dd className="font-mono text-mist-200">{value}</dd>
    </div>
  );
}
