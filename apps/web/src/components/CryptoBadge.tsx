import { CRYPTO_COLORS, type CryptoClass } from "@pqc-dump/shared";
import { cn } from "@/lib/utils";

const labels: Record<CryptoClass, string> = {
  UNENCRYPTED: "UNENCRYPTED",
  CLASSICAL: "CLASSICAL",
  HYBRID: "HYBRID",
  PQC: "PQC",
  UNKNOWN: "UNKNOWN",
};

export function CryptoBadge({
  cryptoClass,
  className,
}: {
  cryptoClass: CryptoClass | string;
  className?: string;
}) {
  const key = (cryptoClass.toUpperCase() as CryptoClass) in CRYPTO_COLORS
    ? (cryptoClass.toUpperCase() as CryptoClass)
    : "UNKNOWN";
  const color = CRYPTO_COLORS[key];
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
