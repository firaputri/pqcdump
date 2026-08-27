import { useEffect, useMemo, useState } from "react";
import ReactECharts from "echarts-for-react";
import { Download } from "lucide-react";
import type { EncryptAnalyzerReport, QuantumRiskClass } from "@pqc-dump/shared";
import { QUANTUM_RISK_COLORS } from "@pqc-dump/shared";
import { client } from "@/lib/api";
import { useSessionScope } from "@/lib/session";
import { downloadBytes, errText } from "@/lib/utils";
import { QuantumRiskBadge } from "@/components/QuantumRiskBadge";
import { PageHeader, Panel, Stat } from "@/components/ui";

export function EncryptAnalyzerPage() {
  const { sessionId } = useSessionScope();
  const [report, setReport] = useState<EncryptAnalyzerReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState<QuantumRiskClass | "all">("all");
  const [exportMsg, setExportMsg] = useState<string | null>(null);

  useEffect(() => {
    void (async () => {
      setError(null);
      try {
        setReport(await client.encryptAnalyzer(sessionId));
      } catch (e) {
        setError(errText(e));
      }
    })();
  }, [sessionId]);

  const chartOption = useMemo(() => {
    if (!report) return {};
    return {
      backgroundColor: "transparent",
      tooltip: { trigger: "item", formatter: "{b}: {c} ({d}%)" },
      series: [
        {
          type: "pie",
          radius: ["48%", "72%"],
          label: { color: "#a8b7d4", fontSize: 11 },
          data: [
            {
              name: "Quantum-Ready",
              value: report.counts.quantum_ready,
              itemStyle: { color: QUANTUM_RISK_COLORS.quantum_ready },
            },
            {
              name: "Safe",
              value: report.counts.safe,
              itemStyle: { color: QUANTUM_RISK_COLORS.safe },
            },
            {
              name: "At Risk / Reduced",
              value: report.counts.at_risk,
              itemStyle: { color: QUANTUM_RISK_COLORS.at_risk },
            },
            {
              name: "Vulnerable",
              value: report.counts.vulnerable,
              itemStyle: { color: QUANTUM_RISK_COLORS.vulnerable },
            },
          ],
        },
      ],
    };
  }, [report]);

  const rows = useMemo(() => {
    const items = report?.items ?? [];
    if (filter === "all") return items;
    return items.filter((i) => i.quantum_class === filter);
  }, [report, filter]);

  async function exportCycloneDx() {
    setExportMsg(null);
    try {
      const bom = await client.encryptAnalyzerCycloneDx(sessionId);
      const text = JSON.stringify(bom, null, 2);
      downloadBytes(
        text,
        `pqc-dump-cbom-${sessionId ?? "all"}.cdx.json`,
        "application/vnd.cyclonedx+json",
      );
      setExportMsg("CycloneDX 1.6 CBOM downloaded.");
    } catch (e) {
      setExportMsg(errText(e));
    }
  }

  return (
    <div>
      <PageHeader
        title="Encrypt Analyzer"
        subtitle="Quantum Readiness & Risk Assessment from cryptographic inventory (CBOM). Classifications follow Shor/Grover impact and NIST PQC posture."
        actions={
          <button
            type="button"
            onClick={() => void exportCycloneDx()}
            className="inline-flex items-center gap-2 rounded-lg bg-signal px-3 py-1.5 text-sm font-semibold text-ink-950"
          >
            <Download className="size-4" />
            Export CycloneDX
          </button>
        }
      />
      {error ? (
        <Panel className="mb-4 border-danger/40 p-3 text-sm text-danger">{error}</Panel>
      ) : null}
      {exportMsg ? <p className="mb-3 text-sm text-mist-300">{exportMsg}</p> : null}

      <div className="mb-6 grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
        <Stat
          label="Analyzer score"
          value={report ? report.score.toFixed(1) : "—"}
          hint={report ? `Grade ${report.grade}` : undefined}
        />
        <Stat
          label="Vulnerable"
          value={report ? report.counts.vulnerable : "—"}
          hint={report ? `${report.percents.vulnerable.toFixed(0)}%` : undefined}
        />
        <Stat
          label="At Risk / Reduced"
          value={report ? report.counts.at_risk : "—"}
          hint={report ? `${report.percents.at_risk.toFixed(0)}%` : undefined}
        />
        <Stat
          label="Safe"
          value={report ? report.counts.safe : "—"}
          hint={report ? `${report.percents.safe.toFixed(0)}%` : undefined}
        />
        <Stat
          label="Quantum-Ready"
          value={report ? report.counts.quantum_ready : "—"}
          hint={report ? `${report.percents.quantum_ready.toFixed(0)}%` : undefined}
        />
      </div>

      <div className="mb-6 grid gap-6 lg:grid-cols-2">
        <Panel className="p-4">
          <h2 className="mb-2 font-medium">Quantum risk mix</h2>
          <p className="mb-2 text-xs text-mist-500">
            Weighted by CBOM occurrence count · {report?.unique_algorithms ?? 0} unique algorithm
            {report?.unique_algorithms === 1 ? "" : "s"}
          </p>
          <ReactECharts option={chartOption} style={{ height: 280 }} />
        </Panel>
        <Panel className="p-5">
          <h2 className="mb-3 font-medium">Recommendations</h2>
          <ul className="space-y-2 text-sm text-mist-300">
            {(report?.recommendations ?? []).map((r) => (
              <li key={r} className="rounded-lg border border-ink-600 bg-ink-900/40 px-3 py-2">
                {r}
              </li>
            ))}
          </ul>
        </Panel>
      </div>

      <Panel className="overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-ink-600 px-4 py-3">
          <div className="text-sm font-medium">CBOM inventory assessment</div>
          <label className="text-xs text-mist-500">
            Class
            <select
              className="ml-2 rounded-lg border border-ink-600 bg-ink-900 px-2 py-1.5 text-xs text-mist-100"
              value={filter}
              onChange={(e) => setFilter(e.target.value as QuantumRiskClass | "all")}
            >
              <option value="all">All</option>
              <option value="vulnerable">Vulnerable</option>
              <option value="at_risk">At Risk / Reduced</option>
              <option value="safe">Safe</option>
              <option value="quantum_ready">Quantum-Ready</option>
            </select>
          </label>
        </div>
        <div className="max-h-[420px] overflow-auto">
          <table className="w-full text-left text-sm">
            <thead className="text-[11px] uppercase tracking-wider text-mist-500">
              <tr>
                <th className="px-4 py-2">Component</th>
                <th className="px-2 py-2">Algorithm</th>
                <th className="px-2 py-2">Family</th>
                <th className="px-2 py-2">Class</th>
                <th className="px-2 py-2">Count</th>
                <th className="px-4 py-2">Rationale</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((e, i) => (
                <tr
                  key={`${e.component}-${e.algorithm}-${e.quantum_class}-${i}`}
                  className="border-t border-ink-700"
                >
                  <td className="px-4 py-2">{e.component}</td>
                  <td className="px-2 py-2 font-mono text-xs">{e.algorithm}</td>
                  <td className="px-2 py-2 text-mist-300">{e.family}</td>
                  <td className="px-2 py-2">
                    <QuantumRiskBadge quantumClass={e.quantum_class} />
                  </td>
                  <td className="px-2 py-2">{e.occurrences}</td>
                  <td className="max-w-md px-4 py-2 text-xs text-mist-300">{e.rationale}</td>
                </tr>
              ))}
              {rows.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-6 text-mist-500">
                    No CBOM entries to assess. Capture traffic or pick a session with flows.
                  </td>
                </tr>
              ) : null}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
}
