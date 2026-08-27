import { useMemo, useState } from "react";
import type { HexDumpLine, PacketView, ProtoTreeNode } from "@pqc-dump/shared";
import { cn } from "@/lib/utils";

export function WiresharkPacketPane({
  packets,
  selected,
  onSelect,
  loading,
  note,
}: {
  packets: PacketView[];
  selected: PacketView | null;
  onSelect: (num: number) => void;
  loading?: boolean;
  note?: string | null;
}) {
  const [filter, setFilter] = useState("");
  const [tab, setTab] = useState<"details" | "bytes" | "content">("details");

  const visible = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return packets;
    return packets.filter((p) =>
      [p.protocol, p.src, p.dst, p.summary, p.content_text ?? "", p.content_kind ?? ""]
        .join(" ")
        .toLowerCase()
        .includes(q),
    );
  }, [packets, filter]);

  const stream = useMemo(() => {
    const parts = packets
      .filter((p) => p.content_kind === "plaintext" && p.content_text)
      .map((p) => `#${p.number} ${p.content_text}`);
    return parts.join("\n\n");
  }, [packets]);

  return (
    <div className="overflow-hidden rounded-xl border border-ink-600 bg-ink-900/40">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-ink-600 px-4 py-2">
        <div className="text-sm font-medium">Packet capture</div>
        <input
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          placeholder="Display filter (proto, ip, plaintext…)"
          className="w-64 rounded-md border border-ink-600 bg-ink-950 px-2 py-1 font-mono text-[11px] text-mist-200"
        />
      </div>
      {note ? <p className="border-b border-ink-700 px-4 py-2 text-xs text-warn">{note}</p> : null}

      <div className="max-h-[240px] overflow-auto border-b border-ink-700">
        <table className="w-full text-left font-mono text-[11px]">
          <thead className="sticky top-0 bg-ink-800 text-[10px] uppercase tracking-wider text-mist-500">
            <tr>
              <th className="px-2 py-1.5">No.</th>
              <th className="px-2 py-1.5">Time</th>
              <th className="px-2 py-1.5">Source</th>
              <th className="px-2 py-1.5">Destination</th>
              <th className="px-2 py-1.5">Protocol</th>
              <th className="px-2 py-1.5">Length</th>
              <th className="px-2 py-1.5">Info</th>
            </tr>
          </thead>
          <tbody>
            {visible.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-3 py-8 text-center text-mist-500">
                  No packets.
                </td>
              </tr>
            ) : (
              visible.map((p) => (
                <tr
                  key={p.number}
                  onClick={() => onSelect(p.number)}
                  className={cn(
                    "cursor-pointer border-t border-ink-800/80 hover:bg-hybrid/10",
                    selected?.number === p.number && "bg-hybrid/20",
                  )}
                >
                  <td className="px-2 py-1 text-signal">{p.number}</td>
                  <td className="px-2 py-1 text-mist-400">
                    {p.timestamp ? p.timestamp.slice(11, 23) : "—"}
                  </td>
                  <td className="px-2 py-1 text-mist-200">{p.src}</td>
                  <td className="px-2 py-1 text-mist-200">{p.dst}</td>
                  <td className={cn("px-2 py-1", protoColor(p.protocol, p.content_kind))}>
                    {p.protocol}
                  </td>
                  <td className="px-2 py-1 text-mist-400">{p.length ?? "—"}</td>
                  <td className="max-w-[320px] truncate px-2 py-1 text-mist-300">
                    {p.content_kind === "plaintext" ? (
                      <span className="mr-1 rounded bg-emerald-500/15 px-1 text-[9px] text-emerald-300">
                        PLAIN
                      </span>
                    ) : p.content_kind === "encrypted" ? (
                      <span className="mr-1 rounded bg-amber-500/15 px-1 text-[9px] text-amber-300">
                        CIPHER
                      </span>
                    ) : null}
                    {p.summary}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      <div className="flex gap-1 border-b border-ink-700 px-3 pt-2">
        {(["details", "bytes", "content"] as const).map((t) => (
          <button
            key={t}
            type="button"
            onClick={() => setTab(t)}
            className={cn(
              "rounded-t px-3 py-1 text-[11px] uppercase tracking-wider",
              tab === t ? "bg-ink-800 text-mist-100" : "text-mist-500 hover:text-mist-200",
            )}
          >
            {t === "details" ? "Packet details" : t === "bytes" ? "Packet bytes" : "Stream / content"}
          </button>
        ))}
        {loading ? <span className="ml-auto self-center text-[11px] text-mist-500">loading…</span> : null}
      </div>

      {tab === "details" ? (
        <div className="max-h-[320px] overflow-auto p-3">
          {!selected ? (
            <p className="text-xs text-mist-500">Select a packet.</p>
          ) : selected.tree && selected.tree.length > 0 ? (
            <ul className="space-y-0.5 font-mono text-[11px] text-mist-200">
              {selected.tree.map((n, i) => (
                <TreeNodeView key={`${n.label}-${i}`} node={n} depth={0} />
              ))}
            </ul>
          ) : (
            <div className="space-y-2 text-xs text-mist-300">
              {selected.encryption_note ? <p>{selected.encryption_note}</p> : null}
              {selected.layers.map((layer) => (
                <div key={layer.name}>
                  <div className="text-signal">{layer.name}</div>
                  {layer.fields.map(([k, v]) => (
                    <div key={k} className="pl-3 text-mist-400">
                      {k}: <span className="text-mist-200">{v}</span>
                    </div>
                  ))}
                </div>
              ))}
            </div>
          )}
        </div>
      ) : null}

      {tab === "bytes" ? (
        <div className="max-h-[320px] overflow-auto p-3">
          {!selected ? (
            <p className="text-xs text-mist-500">—</p>
          ) : selected.hex_dump && selected.hex_dump.length > 0 ? (
            <HexDump lines={selected.hex_dump} />
          ) : (
            <p className="text-xs text-mist-500">Hex dump unavailable for this frame.</p>
          )}
        </div>
      ) : null}

      {tab === "content" ? (
        <div className="max-h-[320px] overflow-auto p-3">
          {selected?.content_kind === "plaintext" && selected.content_text ? (
            <pre className="whitespace-pre-wrap rounded bg-ink-950/60 p-2 font-mono text-[11px] text-emerald-200">
              {selected.content_text}
            </pre>
          ) : selected?.content_kind === "encrypted" ? (
            <p className="text-xs text-amber-200">
              {selected.encryption_note ??
                "Encrypted application data. Bytes are in the Packet bytes tab; inner HTTP is not decrypted."}
            </p>
          ) : (
            <p className="text-xs text-mist-400">
              {selected?.encryption_note ?? "No reconstructed application content for this frame."}
            </p>
          )}
          {stream ? (
            <div className="mt-4">
              <div className="mb-1 text-[10px] uppercase tracking-wider text-mist-500">
                Follow cleartext stream
              </div>
              <pre className="whitespace-pre-wrap rounded bg-ink-950/60 p-2 font-mono text-[11px] text-mist-200">
                {stream}
              </pre>
            </div>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

function protoColor(protocol: string, kind?: string) {
  const p = protocol.toUpperCase();
  if (kind === "plaintext" || p.includes("HTTP") || p.includes("DNS") || p.includes("SSDP")) {
    return "text-emerald-300";
  }
  if (p.includes("TLS") || p.includes("SSL") || p.includes("QUIC") || kind === "encrypted") {
    return "text-amber-300";
  }
  if (p.includes("TCP")) return "text-sky-300";
  if (p.includes("UDP")) return "text-violet-300";
  return "text-mist-100";
}

function TreeNodeView({ node, depth }: { node: ProtoTreeNode; depth: number }) {
  const [open, setOpen] = useState(depth < 2);
  const hasKids = node.children && node.children.length > 0;
  return (
    <li>
      <button
        type="button"
        onClick={() => hasKids && setOpen((v) => !v)}
        className={cn(
          "flex w-full items-start gap-1 rounded px-1 py-0.5 text-left hover:bg-ink-800/80",
          depth === 0 && "font-medium text-mist-100",
        )}
        style={{ paddingLeft: `${depth * 12 + 4}px` }}
      >
        <span className="w-3 shrink-0 text-mist-500">{hasKids ? (open ? "▾" : "▸") : "·"}</span>
        <span className="break-all">{node.label}</span>
      </button>
      {hasKids && open ? (
        <ul>
          {node.children.map((c, i) => (
            <TreeNodeView key={`${c.label}-${i}`} node={c} depth={depth + 1} />
          ))}
        </ul>
      ) : null}
    </li>
  );
}

function HexDump({ lines }: { lines: HexDumpLine[] }) {
  return (
    <pre className="font-mono text-[11px] leading-5 text-mist-300">
      {lines.map((l) => (
        <div key={l.offset} className="flex gap-3">
          <span className="w-10 shrink-0 text-signal">{l.offset}</span>
          <span className="min-w-[22rem] text-mist-200">{l.hex}</span>
          <span className="text-mist-500">{l.ascii}</span>
        </div>
      ))}
    </pre>
  );
}
