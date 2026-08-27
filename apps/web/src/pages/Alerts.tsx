import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import type { Alert } from "@pqc-dump/shared";
import { client } from "@/lib/api";
import { useSessionScope } from "@/lib/session";
import { errText } from "@/lib/utils";
import { PageHeader, Panel } from "@/components/ui";

export function AlertsPage() {
  const { sessionId } = useSessionScope();
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!sessionId) {
      setAlerts([]);
      return;
    }
    setError(null);
    void client
      .alerts(sessionId)
      .then(setAlerts)
      .catch((e) => {
        setAlerts([]);
        setError(errText(e));
      });
  }, [sessionId]);

  return (
    <div>
      <PageHeader
        title="Alerts"
        actions={
          <button
            type="button"
            className="rounded-lg border border-ink-600 bg-ink-800 px-3 py-1.5 text-sm"
            onClick={() =>
              void client
                .alerts(sessionId)
                .then(setAlerts)
                .catch((e) => setError(errText(e)))
            }
          >
            Refresh
          </button>
        }
      />
      {error ? (
        <Panel className="mb-4 border-danger/40 p-3 text-sm text-danger">{error}</Panel>
      ) : null}
      <div className="space-y-3">
        {alerts.map((a) => {
          const body = (
            <div className="flex flex-wrap items-start gap-3">
              <div>
                <div className="flex items-center gap-2">
                  <Severity severity={a.severity} />
                  <h2 className="font-medium">{a.title}</h2>
                </div>
                <p className="mt-1 text-sm text-mist-300">{a.detail}</p>
              </div>
            </div>
          );

          if (a.flow_id) {
            return (
              <Link
                key={a.id}
                to={`/sessions/${a.flow_id}`}
                className="block rounded-xl outline-none transition hover:brightness-110 focus-visible:ring-2 focus-visible:ring-hybrid/50"
              >
                <Panel className="cursor-pointer p-4 transition hover:border-hybrid/40">
                  {body}
                </Panel>
              </Link>
            );
          }

          return (
            <Panel key={a.id} className="p-4">
              {body}
            </Panel>
          );
        })}
        {alerts.length === 0 ? (
          <Panel className="p-8 text-center text-mist-500">No alerts.</Panel>
        ) : null}
      </div>
    </div>
  );
}

function Severity({ severity }: { severity: Alert["severity"] }) {
  const color =
    severity === "critical"
      ? "bg-danger/20 text-danger"
      : severity === "warning"
        ? "bg-warn/20 text-warn"
        : "bg-ink-700 text-mist-300";
  return (
    <span className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${color}`}>
      {severity}
    </span>
  );
}
