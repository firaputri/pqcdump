import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";
import type { Algorithm, Flow } from "@pqc-dump/shared";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

export function shortId(id: string): string {
  return id.slice(0, 8);
}

/** Flow list label: observed transport (UDP/TCP/TLS…), never fingerprint nicknames like pq-ptt. */
export function flowTransportLabel(f: Flow): string {
  let proto = (f.flow.protocol || "unknown").trim();
  if (/pq-?ptt/i.test(proto)) proto = "UDP";
  const svc = f.service_name?.trim();
  if (!svc || /pq-?ptt/i.test(svc)) return proto;
  if (svc.toLowerCase() === proto.toLowerCase()) return proto;
  return svc;
}

/** Service column: classic app name, or transport — never fingerprint nicknames. */
export function flowServiceLabel(f: Flow): string {
  const svc = f.service_name?.trim();
  if (!svc || /pq-?ptt/i.test(svc)) {
    const proto = flowTransportLabel(f);
    return proto.toLowerCase() === "udp" || proto.toLowerCase() === "tcp" ? proto : "—";
  }
  if (/pq-?ptt/i.test(f.flow.protocol || "")) return "UDP";
  return svc;
}

export function parseTimeMs(iso?: string | null): number | null {
  if (!iso) return null;
  const t = Date.parse(iso);
  return Number.isNaN(t) ? null : t;
}

export function formatClock(iso?: string | null): string {
  const ms = parseTimeMs(iso);
  if (ms == null) return "—";
  const d = new Date(ms);
  const pad = (n: number, w = 2) => String(n).padStart(w, "0");
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}`;
}

const WIB_TZ = "Asia/Jakarta";

/** WIB (GMT+7) date/time for session lists. */
export function formatLocalDateTime(iso?: string | null): string {
  const ms = parseTimeMs(iso);
  if (ms == null) return "—";
  return new Date(ms).toLocaleString("en-GB", {
    timeZone: WIB_TZ,
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

/** Default capture session name in Western Indonesia Time (WIB, GMT+7). */
export function defaultCaptureSessionName(date = new Date()): string {
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone: WIB_TZ,
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  }).formatToParts(date);
  const get = (type: Intl.DateTimeFormatPartTypes) =>
    parts.find((p) => p.type === type)?.value ?? "00";
  return `Capture ${get("year")}-${get("month")}-${get("day")} ${get("hour")}:${get("minute")}`;
}

export function formatDelta(fromIso?: string | null, toIso?: string | null): string | null {
  const a = parseTimeMs(fromIso);
  const b = parseTimeMs(toIso);
  if (a == null || b == null || b <= a) return null;
  const sec = (b - a) / 1000;
  return sec < 1 ? `${Math.round(sec * 1000)} ms` : `${sec.toFixed(sec < 10 ? 2 : 1)} s`;
}

export function errText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

/** Empty algorithm list label shared by Services / CryptoMap / Flow Inspector cards. */
export function emptyAlgoLabel(cryptoClass?: string | null): string {
  return cryptoClass === "UNENCRYPTED" ? "Not detected" : "Insufficient evidence";
}

export function downloadBytes(
  data: Uint8Array | ArrayBuffer | string,
  filename: string,
  mime: string,
) {
  let blob: Blob;
  if (typeof data === "string") {
    blob = new Blob([data], { type: mime });
  } else if (data instanceof ArrayBuffer) {
    blob = new Blob([data], { type: mime });
  } else {
    const copy = new ArrayBuffer(data.byteLength);
    new Uint8Array(copy).set(data);
    blob = new Blob([copy], { type: mime });
  }
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function pushUnique(names: string[], value: string) {
  const v = value.trim();
  if (!v || names.includes(v)) return;
  names.push(v);
}

function isAlgoDisplayName(value: string): boolean {
  const v = value.trim();
  if (!v) return false;
  if (v.length > 64) return false;
  const lower = v.toLowerCase();
  if (lower.includes("insufficient") || lower.includes("packet evidence")) return false;
  if (lower.includes("not parsed") || lower.includes("not used to guess")) return false;
  return true;
}

export function flowAlgorithmNames(flow: Flow): string[] {
  const names: string[] = [];
  const list: Algorithm[] = [
    ...(flow.crypto?.key_exchange ?? []),
    ...(flow.crypto?.authentication ?? []),
    ...(flow.crypto?.bulk_encryption ?? []),
  ];
  for (const a of list) {
    if (isAlgoDisplayName(a.name)) pushUnique(names, a.name);
  }
  for (const e of flow.crypto?.evidence ?? []) {
    for (const field of e.fields ?? []) {
      if (
        field.name === "named_group" ||
        field.name === "cipher_suite" ||
        field.name === "algorithm"
      ) {
        if (isAlgoDisplayName(field.value)) pushUnique(names, field.value);
      }
    }
    const summary = e.summary ?? "";
    for (const prefix of ["Negotiated cipher suite: ", "Key share group: "]) {
      if (summary.startsWith(prefix)) {
        const rest = summary.slice(prefix.length).trim();
        if (isAlgoDisplayName(rest)) pushUnique(names, rest);
      }
    }
  }
  return names;
}

export function formatAlgorithmCell(flow: Flow): string {
  const names = flowAlgorithmNames(flow);
  if (names.length > 0) return names.join(", ");
  const cls = flow.crypto?.class;
  if (cls === "UNENCRYPTED") return "Not detected";
  if (cls === "HYBRID" || cls === "PQC" || cls === "CLASSICAL") return "Handshake not parsed";
  return "Insufficient evidence";
}

export function mergeLiveFlow(prev: Flow | undefined, next: Flow): Flow {
  if (!prev || prev.id !== next.id) return next;
  const unionAlgs = (a: Algorithm[] = [], b: Algorithm[] = []) => {
    const out = [...a];
    for (const x of b) {
      if (!out.some((y) => y.id === x.id)) out.push(x);
    }
    return out;
  };
  return {
    ...next,
    crypto: {
      ...next.crypto,
      key_exchange: unionAlgs(prev.crypto?.key_exchange, next.crypto?.key_exchange),
      authentication: unionAlgs(prev.crypto?.authentication, next.crypto?.authentication),
      bulk_encryption: unionAlgs(prev.crypto?.bulk_encryption, next.crypto?.bulk_encryption),
      evidence: [...(prev.crypto?.evidence ?? []), ...(next.crypto?.evidence ?? [])].filter(
        (e, i, all) => all.findIndex((x) => x.summary === e.summary && x.kind === e.kind) === i,
      ),
    },
    packet_count: Math.max(prev.packet_count, next.packet_count),
    byte_count: Math.max(prev.byte_count, next.byte_count),
  };
}
