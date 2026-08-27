import { useEffect, useMemo, useState } from "react";
import ReactECharts from "echarts-for-react";
import type { BaselinePolicy, CbomEntry, QuantumReadiness } from "@pqc-dump/shared";
import { client } from "@/lib/api";
import { useSessionScope } from "@/lib/session";
import { errText } from "@/lib/utils";
import { PageHeader, Panel, Stat } from "@/components/ui";

export function MigrationPage() {
  const { sessionId } = useSessionScope();
  const [readiness, setReadiness] = useState<QuantumReadiness | null>(null);
  const [cbom, setCbom] = useState<CbomEntry[]>([]);
  const [policy, setPolicy] = useState<BaselinePolicy | null>(null);
  const [saveMsg, setSaveMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void (async () => {
      setError(null);
      try {
        setReadiness(await client.readiness(sessionId));
        setCbom(await client.cbom(sessionId));
        setPolicy(await client.policy());
      } catch (e) {
        setError(errText(e));
      }
    })();
  }, [sessionId]);

  const chartOption = useMemo(() => {
    if (!readiness) return {};
    return {
      backgroundColor: "transparent",
      tooltip: { trigger: "item" },
      series: [
        {
          type: "pie",
          radius: ["48%", "72%"],
          label: { color: "#a8b7d4", fontSize: 11 },
          data: [
            { name: "PQC", value: readiness.pqc_pct, itemStyle: { color: "#34d399" } },
            { name: "HYBRID", value: readiness.hybrid_pct, itemStyle: { color: "#38bdf8" } },
            { name: "CLASSICAL", value: readiness.classical_pct, itemStyle: { color: "#f59e0b" } },
            { name: "UNENCRYPTED", value: readiness.unencrypted_pct, itemStyle: { color: "#ef4444" } },
            { name: "UNKNOWN", value: readiness.unknown_pct, itemStyle: { color: "#94a3b8" } },
          ],
        },
      ],
    };
  }, [readiness]);

  async function savePolicy() {
    if (!policy) return;
    setSaveMsg(null);
    try {
      await client.savePolicy(policy);
      setSaveMsg("Saved.");
    } catch (e) {
      setSaveMsg(errText(e));
    }
  }

  return (
    <div>
      <PageHeader title="Migration" />
      {error ? (
        <Panel className="mb-4 border-danger/40 p-3 text-sm text-danger">{error}</Panel>
      ) : null}

      <div className="mb-6 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <Stat label="Readiness score" value={readiness ? readiness.score.toFixed(1) : "—"} hint={readiness?.grade} />
        <Stat label="PQC %" value={readiness ? readiness.pqc_pct.toFixed(0) : "—"} />
        <Stat label="Hybrid %" value={readiness ? readiness.hybrid_pct.toFixed(0) : "—"} />
        <Stat label="Classical %" value={readiness ? readiness.classical_pct.toFixed(0) : "—"} />
      </div>

      <div className="mb-6 grid gap-6 lg:grid-cols-2">
        <Panel className="p-4">
          <h2 className="mb-2 font-medium">Crypto mix</h2>
          <ReactECharts option={chartOption} style={{ height: 280 }} />
        </Panel>
        <Panel className="p-5">
          <h2 className="mb-3 font-medium">Recommendations</h2>
          <ul className="space-y-2 text-sm text-mist-300">
            {(readiness?.recommendations ?? []).map((r) => (
              <li key={r} className="rounded-lg border border-ink-600 bg-ink-900/40 px-3 py-2">
                {r}
              </li>
            ))}
          </ul>
        </Panel>
      </div>

      <Panel className="mb-6 overflow-hidden">
        <div className="border-b border-ink-600 px-4 py-3 text-sm font-medium">Crypto inventory (CBOM)</div>
        <div className="max-h-[320px] overflow-auto">
          <table className="w-full text-left text-sm">
            <thead className="text-[11px] uppercase tracking-wider text-mist-500">
              <tr>
                <th className="px-4 py-2">Component</th>
                <th className="px-2 py-2">Algorithm</th>
                <th className="px-2 py-2">QS</th>
                <th className="px-2 py-2">Hybrid</th>
                <th className="px-2 py-2">Count</th>
                <th className="px-4 py-2">Risk</th>
              </tr>
            </thead>
            <tbody>
              {cbom.map((e, i) => (
                <tr key={`${e.component}-${e.algorithm}-${i}`} className="border-t border-ink-700">
                  <td className="px-4 py-2">{e.component}</td>
                  <td className="px-2 py-2 font-mono text-xs">{e.algorithm}</td>
                  <td className="px-2 py-2">{e.quantum_safe ? "yes" : "no"}</td>
                  <td className="px-2 py-2">{e.hybrid ? "yes" : "no"}</td>
                  <td className="px-2 py-2">{e.occurrences}</td>
                  <td className="px-4 py-2">{e.risk.toFixed(2)}</td>
                </tr>
              ))}
              {cbom.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-6 text-mist-500">
                    No CBOM entries yet.
                  </td>
                </tr>
              ) : null}
            </tbody>
          </table>
        </div>
      </Panel>

      {policy ? (
        <Panel className="p-5">
          <div className="mb-4 flex items-center justify-between gap-3">
            <h2 className="font-medium">Baseline policy</h2>
            <button
              type="button"
              onClick={() => void savePolicy()}
              className="rounded-lg bg-signal px-3 py-1.5 text-sm font-semibold text-ink-950"
            >
              Save
            </button>
          </div>
          {saveMsg ? <p className="mb-3 text-sm text-mist-300">{saveMsg}</p> : null}
          <div className="grid gap-4 md:grid-cols-2">
            <label className="text-sm">
              <span className="mb-1 block text-mist-500">Name</span>
              <input
                className="w-full rounded-lg border border-ink-600 bg-ink-900 px-3 py-2"
                value={policy.name}
                onChange={(e) => setPolicy({ ...policy, name: e.target.value })}
              />
            </label>
            <label className="text-sm">
              <span className="mb-1 block text-mist-500">Min TLS version</span>
              <input
                className="w-full rounded-lg border border-ink-600 bg-ink-900 px-3 py-2 font-mono"
                value={policy.min_tls_version}
                onChange={(e) => setPolicy({ ...policy, min_tls_version: e.target.value })}
              />
            </label>
            <label className="text-sm">
              <span className="mb-1 block text-mist-500">Min readiness score</span>
              <input
                type="number"
                className="w-full rounded-lg border border-ink-600 bg-ink-900 px-3 py-2"
                value={policy.min_readiness_score}
                onChange={(e) =>
                  setPolicy({ ...policy, min_readiness_score: Number(e.target.value) })
                }
              />
            </label>
            <label className="text-sm md:col-span-2">
              <span className="mb-1 block text-mist-500">Require HYBRID/PQC for (comma-separated)</span>
              <input
                className="w-full rounded-lg border border-ink-600 bg-ink-900 px-3 py-2 font-mono text-sm"
                value={policy.require_hybrid_or_pqc_for.join(", ")}
                onChange={(e) =>
                  setPolicy({
                    ...policy,
                    require_hybrid_or_pqc_for: e.target.value
                      .split(",")
                      .map((s) => s.trim())
                      .filter(Boolean),
                  })
                }
              />
            </label>
            <label className="text-sm md:col-span-2">
              <span className="mb-1 block text-mist-500">Banned algorithms (comma-separated)</span>
              <input
                className="w-full rounded-lg border border-ink-600 bg-ink-900 px-3 py-2 font-mono text-sm"
                value={policy.banned_algorithms.join(", ")}
                onChange={(e) =>
                  setPolicy({
                    ...policy,
                    banned_algorithms: e.target.value
                      .split(",")
                      .map((s) => s.trim())
                      .filter(Boolean),
                  })
                }
              />
            </label>
            <label className="flex items-center gap-2 text-sm md:col-span-2">
              <input
                type="checkbox"
                checked={policy.allow_unencrypted}
                onChange={(e) => setPolicy({ ...policy, allow_unencrypted: e.target.checked })}
              />
              Allow unencrypted traffic
            </label>
          </div>
        </Panel>
      ) : null}
    </div>
  );
}
