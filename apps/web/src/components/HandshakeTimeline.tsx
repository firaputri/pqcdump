import type { HandshakeEvent } from "@pqc-dump/shared";

export function HandshakeTimeline({ events }: { events: HandshakeEvent[] }) {
  if (events.length === 0) {
    return (
      <p className="text-sm text-mist-500">
        No handshake events for this flow. TLS/QUIC messages are extracted from TShark metadata only.
      </p>
    );
  }

  return (
    <ol className="relative space-y-0 border-l border-ink-600 pl-5">
      {events.map((ev, i) => {
        const client = ev.direction === "client_to_server";
        return (
          <li
            key={`${ev.seq}-${ev.message}`}
            className="relative pb-5 last:pb-0"
            style={{
              animation: `fadeSlide 420ms ease ${i * 70}ms both`,
            }}
          >
            <span
              className={`absolute -left-[23px] top-1 size-3 rounded-full ring-4 ring-ink-900 ${
                client ? "bg-hybrid" : "bg-signal"
              }`}
            />
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <span className="font-medium text-mist-100">{ev.message}</span>
              <span className="font-mono text-[10px] text-mist-500">
                {client ? "C→S" : ev.direction === "server_to_client" ? "S→C" : "?"}
                {ev.packet_number != null ? ` · #${ev.packet_number}` : ""}
              </span>
            </div>
            {ev.details?.length ? (
              <ul className="mt-1 space-y-0.5 font-mono text-[11px] text-mist-300">
                {ev.details.map((pair) => {
                  const k = Array.isArray(pair) ? pair[0] : String(pair);
                  const v = Array.isArray(pair) ? pair[1] : "";
                  return (
                    <li key={`${k}-${v}`}>
                      <span className="text-mist-500">{k}:</span> {v}
                    </li>
                  );
                })}
              </ul>
            ) : null}
          </li>
        );
      })}
      <style>{`
        @keyframes fadeSlide {
          from { opacity: 0; transform: translateY(6px); }
          to { opacity: 1; transform: translateY(0); }
        }
      `}</style>
    </ol>
  );
}
