import { cn } from "@/lib/utils";

export function Panel({
  children,
  className,
}: {
  children: React.ReactNode;
  className?: string;
}) {
  return <div className={cn("panel rounded-xl", className)}>{children}</div>;
}

export function PageHeader({
  title,
  subtitle,
  actions,
}: {
  title: string;
  subtitle?: string;
  actions?: React.ReactNode;
}) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div>
        <h1 className="font-[family-name:var(--font-display)] text-2xl font-semibold tracking-tight text-mist-100">
          {title}
        </h1>
        {subtitle ? <p className="mt-1 max-w-2xl text-sm text-mist-500">{subtitle}</p> : null}
      </div>
      {actions}
    </div>
  );
}

export function Stat({
  label,
  value,
  hint,
}: {
  label: string;
  value: string | number;
  hint?: string;
}) {
  return (
    <div className="panel rounded-xl px-4 py-3">
      <div className="text-[11px] uppercase tracking-[0.14em] text-mist-500">{label}</div>
      <div className="mt-1 font-[family-name:var(--font-display)] text-2xl font-semibold text-mist-100">
        {value}
      </div>
      {hint ? <div className="mt-1 text-xs text-mist-500">{hint}</div> : null}
    </div>
  );
}
