export function PacketKind({ kind }: { kind?: string }) {
  if (kind === "plaintext") {
    return <span className="rounded bg-emerald-500/15 px-1 text-[10px] text-emerald-300">PLAIN</span>;
  }
  if (kind === "encrypted") {
    return <span className="rounded bg-amber-500/15 px-1 text-[10px] text-amber-300">CIPHER</span>;
  }
  if (kind === "metadata") {
    return <span className="rounded bg-ink-700 px-1 text-[10px] text-mist-400">META</span>;
  }
  return null;
}
