import type { ActivityLog } from "@pqc-dump/shared";
import { Panel } from "@/components/ui";
import { cn } from "@/lib/utils";

export function ActivityLogPanel({
  logs,
  title = "Work log",
}: {
  logs: ActivityLog[];
  title?: string;
}) {
  return (
    <Panel className="overflow-hidden">
      <div className="flex items-center justify-between border-b border-ink-600 px-4 py-3">
        <div className="text-sm font-medium">{title}</div>
        <button
          type="button"
          className="text-[11px] text-hybrid hover:underline"
          onClick={() => {
            const text = logs
              .slice()
              .reverse()
              .map((l) => `${l.ts} [${l.level}] [${l.source}] ${l.message}`)
              .join("\n");
            void navigator.clipboard.writeText(text);
          }}
        >
          Copy log
        </button>
      </div>
      <ul className="max-h-[240px] space-y-0.5 overflow-auto p-3 font-mono text-[11px]">
        {logs.length === 0 ? (
          <li className="text-mist-500">Log is empty.</li>
        ) : (
          logs.map((l, i) => (
            <li key={`${l.ts}-${i}`} className="flex gap-2">
              <span className="w-[72px] shrink-0 text-mist-600">{l.ts.slice(11, 23)}</span>
              <span className="w-16 shrink-0 text-mist-500">{l.source}</span>
              <span
                className={cn(
                  l.level === "ok" && "text-emerald-400",
                  l.level === "cipher" && "text-amber-400",
                  l.level === "error" && "text-red-400",
                  l.level === "info" && "text-mist-300",
                )}
              >
                {l.message}
              </span>
            </li>
          ))
        )}
      </ul>
    </Panel>
  );
}
