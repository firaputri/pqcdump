import { useEffect, useMemo, useRef, useState, type MutableRefObject } from "react";
import { Panel } from "@/components/ui";
import {
  emptyLogCounters,
  liveCaptureCache,
  persistLogCache,
  type CollectLog,
  type LogCounters,
  type LogSink,
} from "@/lib/live-capture-cache";

function stampTime(): string {
  return new Date().toISOString().slice(11, 23);
}

function isCaptureLog(message: string): boolean {
  if (/^\[inspect\]/i.test(message) || /^\[key-trial\]/i.test(message)) return false;
  if (/^\[system\]/i.test(message) && !/error|fail/i.test(message)) return false;
  return true;
}

function isPacketLog(message: string): boolean {
  return /^#\d+\s/.test(message);
}

export function CollectingLogPanel({
  sinkRef,
  resetRef,
  capturing,
}: {
  sinkRef: MutableRefObject<LogSink>;
  resetRef: MutableRefObject<() => void>;
  capturing: boolean;
}) {
  const [logs, setLogs] = useState<CollectLog[]>(() => liveCaptureCache.logs);
  const [paused, setPaused] = useState(false);
  const [filter, setFilter] = useState<"all" | "plain" | "cipher" | "flow" | "error">("all");
  const [stats, setStats] = useState(() => ({
    plain: liveCaptureCache.logStats.plain,
    cipher: liveCaptureCache.logStats.cipher,
    flow: liveCaptureCache.logStats.flow,
    dropped: liveCaptureCache.logStats.dropped,
  }));
  const buf = useRef<CollectLog[]>([...liveCaptureCache.logs]);
  const statsRef = useRef<LogCounters>({ ...liveCaptureCache.logStats });
  const pausedRef = useRef(false);
  const seq = useRef(liveCaptureCache.logSeq);
  const flushTimer = useRef<number | null>(null);
  const skippedWhilePaused = useRef(liveCaptureCache.skippedWhilePaused);

  useEffect(() => {
    pausedRef.current = paused;
  }, [paused]);

  useEffect(() => {
    resetRef.current = () => {
      buf.current = [];
      statsRef.current = emptyLogCounters();
      skippedWhilePaused.current = 0;
      seq.current = 0;
      persistLogCache([], statsRef.current, 0, 0);
      setPaused(false);
      setLogs([]);
      setStats({ plain: 0, cipher: 0, flow: 0, dropped: 0 });
    };
    return () => {
      persistLogCache(buf.current, statsRef.current, seq.current, skippedWhilePaused.current);
      resetRef.current = () => undefined;
    };
  }, [resetRef]);

  const scheduleFlush = () => {
    if (flushTimer.current != null) return;
    flushTimer.current = window.setTimeout(() => {
      flushTimer.current = null;
      const nextLogs = buf.current.slice(0, 400);
      setLogs(nextLogs);
      setStats({ ...statsRef.current });
      persistLogCache(nextLogs, statsRef.current, seq.current, skippedWhilePaused.current);
    }, 70);
  };

  useEffect(() => {
    sinkRef.current = (level, message) => {
      if (!isCaptureLog(message)) return;

      const packet = isPacketLog(message);
      const flowLine = /\bflow\b/i.test(message) && !packet;
      if (packet) {
        if (level === "ok" || /plaintext recovered/i.test(message)) statsRef.current.plain += 1;
        else if (level === "cipher" || /ciphertext/i.test(message)) statsRef.current.cipher += 1;
      }
      if (flowLine) statsRef.current.flow += 1;

      let keep = true;
      if (packet) {
        statsRef.current.shownPkts += 1;
        const n = statsRef.current.shownPkts;
        const interesting = level === "ok" || level === "error";
        keep = interesting ? n <= 50 || n % 15 === 0 : n <= 20 || n % 25 === 0;
        if (!keep) statsRef.current.dropped += 1;
      }

      if (!keep) {
        scheduleFlush();
        return;
      }

      if (pausedRef.current) {
        skippedWhilePaused.current += 1;
        scheduleFlush();
        return;
      }

      const next: CollectLog = {
        id: ++seq.current,
        t: stampTime(),
        level,
        message,
        count: 1,
      };
      const head = buf.current[0];
      if (head && head.level === level && head.message === message) {
        buf.current = [{ ...head, count: head.count + 1, t: next.t }, ...buf.current.slice(1)];
      } else {
        buf.current = [next, ...buf.current].slice(0, 400);
      }
      scheduleFlush();
    };
    return () => {
      sinkRef.current = () => undefined;
      if (flushTimer.current != null) window.clearTimeout(flushTimer.current);
    };
  }, [sinkRef]);

  const visible = useMemo(() => {
    return logs.filter((l) => {
      if (filter === "all") return true;
      if (filter === "plain") return l.level === "ok" || /plaintext/i.test(l.message);
      if (filter === "cipher") return l.level === "cipher" || /ciphertext/i.test(l.message);
      if (filter === "flow") return /\bflow\b/i.test(l.message) && !isPacketLog(l.message);
      return l.level === "error" || /fail|error|denied/i.test(l.message);
    });
  }, [logs, filter]);

  function clearLogs() {
    buf.current = [];
    statsRef.current = emptyLogCounters();
    skippedWhilePaused.current = 0;
    seq.current = 0;
    persistLogCache([], statsRef.current, 0, 0);
    setLogs([]);
    setStats({ plain: 0, cipher: 0, flow: 0, dropped: 0 });
  }

  return (
    <Panel className="overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-ink-600 px-4 py-3">
        <div>
          <div className="text-sm font-medium">Collecting log</div>
          <div className="mt-0.5 font-mono text-[11px] text-mist-500">
            {capturing ? "live" : "idle"} · plain {stats.plain} · cipher {stats.cipher} · flows{" "}
            {stats.flow}
            {stats.dropped ? ` · ${stats.dropped} sampled out` : ""}
            {paused && skippedWhilePaused.current
              ? ` · ${skippedWhilePaused.current} while paused`
              : ""}
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {(
            [
              ["all", "All"],
              ["plain", "Plain"],
              ["cipher", "Cipher"],
              ["flow", "Flows"],
              ["error", "Errors"],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => setFilter(id)}
              className={`rounded-md px-2 py-1 text-[11px] ${
                filter === id
                  ? "bg-signal/15 text-signal ring-1 ring-signal/40"
                  : "border border-ink-600 text-mist-400 hover:text-mist-200"
              }`}
            >
              {label}
            </button>
          ))}
          <button
            type="button"
            onClick={() => setPaused((v) => !v)}
            className="rounded-md border border-ink-600 px-2 py-1 text-[11px] text-mist-300 hover:text-mist-100"
          >
            {paused ? "Resume" : "Pause"}
          </button>
          <button
            type="button"
            onClick={clearLogs}
            className="rounded-md border border-ink-600 px-2 py-1 text-[11px] text-mist-300 hover:text-mist-100"
          >
            Clear
          </button>
          <button
            type="button"
            className="text-[11px] text-hybrid hover:underline"
            onClick={() => {
              const text = buf.current
                .slice()
                .reverse()
                .map((l) => `${l.t} [${l.level}] ${l.message}${l.count > 1 ? ` ×${l.count}` : ""}`)
                .join("\n");
              void navigator.clipboard.writeText(text);
            }}
          >
            Copy
          </button>
        </div>
      </div>
      <ul className="max-h-[360px] space-y-0.5 overflow-auto p-3 font-mono text-[11px]">
        {visible.length === 0 ? (
          <li className="text-mist-500">
            {logs.length === 0
              ? "Log is empty — start capture to collect events."
              : "No lines match this filter."}
          </li>
        ) : (
          visible.map((l) => (
            <li key={l.id} className="flex gap-2">
              <span className="w-[72px] shrink-0 text-mist-600">{l.t}</span>
              <span
                className={
                  l.level === "ok"
                    ? "text-emerald-400"
                    : l.level === "cipher"
                      ? "text-amber-400"
                      : l.level === "error"
                        ? "text-red-400"
                        : "text-mist-300"
                }
              >
                {l.message}
                {l.count > 1 ? <span className="ml-1 text-mist-500">×{l.count}</span> : null}
              </span>
            </li>
          ))
        )}
      </ul>
    </Panel>
  );
}
