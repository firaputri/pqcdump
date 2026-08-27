export type CaptureStatsView = {
  received: number;
  dropped: number;
  captured: number;
  receive_pct: number;
  loss_pct: number;
};

export type CollectLog = {
  id: number;
  t: string;
  level: string;
  message: string;
  count: number;
};

export type LogCounters = {
  plain: number;
  cipher: number;
  flow: number;
  dropped: number;
  shownPkts: number;
};

export type LogSink = (level: string, message: string) => void;

export function emptyLogCounters(): LogCounters {
  return { plain: 0, cipher: 0, flow: 0, dropped: 0, shownPkts: 0 };
}

/** Survives Live Capture unmount when navigating to other pages. */
export const liveCaptureCache = {
  captureStats: null as CaptureStatsView | null,
  logs: [] as CollectLog[],
  logStats: emptyLogCounters(),
  logSeq: 0,
  skippedWhilePaused: 0,
};

export function persistLogCache(
  logs: CollectLog[],
  stats: LogCounters,
  seq: number,
  skipped: number,
) {
  liveCaptureCache.logs = logs;
  liveCaptureCache.logStats = { ...stats };
  liveCaptureCache.logSeq = seq;
  liveCaptureCache.skippedWhilePaused = skipped;
}
