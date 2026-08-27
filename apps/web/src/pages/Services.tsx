import { useEffect, useState } from "react";
import type { ServiceSummary } from "@pqc-dump/shared";
import { client } from "@/lib/api";
import { useSessionScope } from "@/lib/session";
import { emptyAlgoLabel, errText } from "@/lib/utils";
import { CryptoBadge } from "@/components/CryptoBadge";
import { PageHeader, Panel } from "@/components/ui";

export function ServicesPage() {
  const { sessionId } = useSessionScope();
  const [services, setServices] = useState<ServiceSummary[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!sessionId) {
      setServices([]);
      return;
    }
    setError(null);
    void client
      .services(sessionId)
      .then(setServices)
      .catch((e) => {
        setServices([]);
        setError(errText(e));
      });
  }, [sessionId]);

  return (
    <div>
      <PageHeader title="Services" />
      {error ? (
        <Panel className="mb-4 border-danger/40 p-3 text-sm text-danger">{error}</Panel>
      ) : null}
      {services.length === 0 ? (
        <Panel className="p-8 text-center text-mist-500">
          {sessionId ? "No services in this session." : "Select a session."}
        </Panel>
      ) : (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {services.map((s) => (
            <Panel key={s.name} className="p-5">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <h2 className="font-[family-name:var(--font-display)] text-xl font-semibold">{s.name}</h2>
                  <p className="mt-1 font-mono text-xs text-mist-500">
                    {s.protocol}
                    {s.port != null ? ` · :${s.port}` : ""}
                  </p>
                </div>
                <CryptoBadge cryptoClass={s.dominant_class} />
              </div>
              <dl className="mt-4 grid grid-cols-3 gap-2 text-center text-sm">
                <div className="rounded-lg bg-ink-900/70 py-2">
                  <dt className="text-[10px] uppercase text-mist-500">Flows</dt>
                  <dd className="font-semibold">{s.flow_count}</dd>
                </div>
                <div className="rounded-lg bg-ink-900/70 py-2">
                  <dt className="text-[10px] uppercase text-mist-500">Endpoints</dt>
                  <dd className="font-semibold">{s.endpoints}</dd>
                </div>
                <div className="rounded-lg bg-ink-900/70 py-2">
                  <dt className="text-[10px] uppercase text-mist-500">Risk</dt>
                  <dd className="font-semibold">{s.avg_risk.toFixed(2)}</dd>
                </div>
              </dl>
              <div className="mt-4 flex flex-wrap gap-1.5">
                {s.algorithms.length === 0 ? (
                  <span className="text-xs text-mist-500">
                    {emptyAlgoLabel(s.dominant_class)}
                  </span>
                ) : (
                  s.algorithms.map((a) => (
                    <span
                      key={a}
                      className="rounded-md border border-ink-600 bg-ink-800 px-2 py-0.5 font-mono text-[11px]"
                    >
                      {a}
                    </span>
                  ))
                )}
              </div>
            </Panel>
          ))}
        </div>
      )}
    </div>
  );
}
