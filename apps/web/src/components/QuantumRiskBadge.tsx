import { QUANTUM_RISK_COLORS, type QuantumRiskClass } from "@pqc-dump/shared";
import { cn } from "@/lib/utils";

const labels: Record<QuantumRiskClass, string> = {
  vulnerable: "Vulnerable",
  at_risk: "At Risk / Reduced",
  safe: "Quantum-Safe",
  quantum_ready: "Quantum-Ready",
};

export function QuantumRiskBadge({
  quantumClass,
  className,
}: {
  quantumClass: QuantumRiskClass | string;
  className?: string;
}) {
  const key = (
    quantumClass in QUANTUM_RISK_COLORS ? quantumClass : "at_risk"
  ) as QuantumRiskClass;
  const color = QUANTUM_RISK_COLORS[key];
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 font-mono text-[11px] font-semibold tracking-wide",
        className,
      )}
      style={{
        color,
        background: `${color}22`,
        border: `1px solid ${color}55`,
      }}
    >
      <span className="size-1.5 rounded-full" style={{ background: color }} />
      {labels[key]}
    </span>
  );
}
