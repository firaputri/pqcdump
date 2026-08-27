import { ChevronDown, ChevronRight } from "lucide-react";
import { Panel } from "@/components/ui";

export function InspectCard({
  title,
  hint,
  open,
  onToggle,
  children,
}: {
  title: string;
  hint?: string;
  open: boolean;
  onToggle: () => void;
  children: React.ReactNode;
}) {
  return (
    <Panel className="overflow-hidden">
      <button
        type="button"
        onClick={onToggle}
        className="flex w-full items-center gap-3 px-4 py-3 text-left transition hover:bg-ink-800/50"
      >
        {open ? (
          <ChevronDown className="size-4 shrink-0 text-signal" />
        ) : (
          <ChevronRight className="size-4 shrink-0 text-mist-500" />
        )}
        <span className="flex-1 text-sm font-medium text-mist-100">{title}</span>
        {hint ? <span className="truncate text-[11px] text-mist-500">{hint}</span> : null}
      </button>
      {open ? <div className="border-t border-ink-600 p-4">{children}</div> : null}
    </Panel>
  );
}
