import { useEffect, useMemo, useRef, useState } from "react";
import cytoscape from "cytoscape";
// @ts-expect-error no types shipped for fcose
import fcose from "cytoscape-fcose";
import { CRYPTO_COLORS, type CryptoClass, type Flow } from "@pqc-dump/shared";
import { client } from "@/lib/api";
import { useSessionScope } from "@/lib/session";
import { emptyAlgoLabel, errText } from "@/lib/utils";
import { CryptoBadge } from "@/components/CryptoBadge";
import { PageHeader, Panel } from "@/components/ui";

cytoscape.use(fcose);

type Relation = {
  id: string;
  source: string;
  target: string;
  /** Dominant (highest-risk) class — used for edge color / badge. */
  class: CryptoClass;
  /** All crypto classes seen on this host↔host path — used by the filter. */
  classes: CryptoClass[];
  protocols: string[];
  algorithms: string[];
  packets: number;
  flows: number;
};

type HostNode = {
  id: string;
  label: string;
  class: CryptoClass;
  risk: number;
  degree: number;
};

const CLASS_RANK: Record<string, number> = {
  UNENCRYPTED: 4,
  CLASSICAL: 3,
  UNKNOWN: 2,
  HYBRID: 1,
  PQC: 0,
};

/** All-map paint priority so HYBRID/PQC/UNENCRYPTED stay visible (not buried by CLASSICAL). */
const ALL_MAP_PAINT_PRIORITY: CryptoClass[] = [
  "PQC",
  "HYBRID",
  "UNENCRYPTED",
  "CLASSICAL",
  "UNKNOWN",
];

function paintClassForAllMap(rel: Relation): CryptoClass {
  const present = new Set<CryptoClass>(rel.classes?.length ? rel.classes : [rel.class]);

  // Infer from algorithms when stored class is UNKNOWN/CLASSICAL but path is hybrid/PQC.
  const algBlob = rel.algorithms.join(" ").toUpperCase();
  const protoBlob = rel.protocols.join(" ").toUpperCase();
  const blob = `${algBlob} ${protoBlob}`;
  const hasPqcToken =
    /MLKEM|KYBER|DILITHIUM|SPHINCS|FALCON|BIKE|HQC|FRODO|NTRU/.test(blob);
  const hasClassicalToken =
    /X25519|X448|P256|P384|P521|SECP|ECDH|RSA|ECDSA|AES|CHACHA/.test(blob);
  if (hasPqcToken && hasClassicalToken) present.add("HYBRID");
  else if (hasPqcToken) present.add("PQC");
  if (
    present.has("UNKNOWN") &&
    (/PLAIN|CLEARTEXT|HTTP(?!S)/.test(blob) ||
      (rel.protocols.includes("TCP") && rel.algorithms.length === 0 && !/TLS|SSL|QUIC|SSH/.test(blob)))
  ) {
    // leave UNKNOWN unless clearly unencrypted protocol-only — skip aggressive guess
  }

  for (const c of ALL_MAP_PAINT_PRIORITY) {
    if (present.has(c)) return c;
  }
  return rel.class ?? "UNKNOWN";
}

function hostOf(ip: string, port: number, hostname?: string | null) {
  return {
    id: ip,
    label: hostname && hostname.length < 28 ? hostname : ip,
    tip: `${ip}${port ? `:${port}` : ""}`,
  };
}

function buildGraph(flows: Flow[]): { nodes: HostNode[]; edges: Relation[] } {
  const nodeMap = new Map<string, HostNode>();
  const edgeMap = new Map<string, Relation>();

  const bumpNode = (id: string, label: string, cls: CryptoClass, risk: number) => {
    const cur = nodeMap.get(id);
    if (!cur) {
      nodeMap.set(id, { id, label, class: cls, risk, degree: 0 });
      return;
    }
    if (risk > cur.risk) {
      cur.risk = risk;
      cur.class = cls;
    } else if ((CLASS_RANK[cls] ?? 0) > (CLASS_RANK[cur.class] ?? 0)) {
      cur.class = cls;
    }
    if (label !== id && cur.label === id) cur.label = label;
  };

  for (const f of flows) {
    const srcIp = f.flow?.src?.ip;
    const dstIp = f.flow?.dst?.ip;
    if (!srcIp || !dstIp) continue;

    const src = hostOf(srcIp, f.flow.src.port ?? 0, f.flow.src.hostname);
    const dst = hostOf(dstIp, f.flow.dst.port ?? 0, f.flow.dst.hostname);
    bumpNode(src.id, src.label, f.crypto.class, f.crypto.risk_score);
    bumpNode(dst.id, dst.label, f.crypto.class, f.crypto.risk_score);

    // Undirected host↔host key so A→B and B→A merge into one relation.
    const a = src.id <= dst.id ? src.id : dst.id;
    const b = src.id <= dst.id ? dst.id : src.id;
    if (a === b) continue; // skip self loops
    const key = `${a}|${b}`;
    const algs = [
      ...f.crypto.key_exchange,
      ...f.crypto.authentication,
      ...f.crypto.bulk_encryption,
    ].map((x) => x.name);

    const edge = edgeMap.get(key);
    if (!edge) {
      edgeMap.set(key, {
        id: key,
        source: a,
        target: b,
        class: f.crypto.class,
        classes: [f.crypto.class],
        protocols: [f.flow.protocol],
        algorithms: [...new Set(algs)],
        packets: f.packet_count,
        flows: 1,
      });
    } else {
      edge.packets += f.packet_count;
      edge.flows += 1;
      if (!edge.protocols.includes(f.flow.protocol)) edge.protocols.push(f.flow.protocol);
      for (const alg of algs) if (!edge.algorithms.includes(alg)) edge.algorithms.push(alg);
      if (!edge.classes.includes(f.crypto.class)) edge.classes.push(f.crypto.class);
      if ((CLASS_RANK[f.crypto.class] ?? 0) > (CLASS_RANK[edge.class] ?? 0)) {
        edge.class = f.crypto.class;
      }
    }
  }

  for (const e of edgeMap.values()) {
    const s = nodeMap.get(e.source);
    const t = nodeMap.get(e.target);
    if (s) s.degree += 1;
    if (t) t.degree += 1;
  }

  return { nodes: [...nodeMap.values()], edges: [...edgeMap.values()] };
}

function focusRelation(cy: cytoscape.Core, rel: Relation) {
  cy.batch(() => {
    cy.elements().addClass("dim").removeClass("focus");
    const edge = cy.getElementById(rel.id);
    if (edge.nonempty()) {
      edge.addClass("focus").removeClass("dim");
      edge.connectedNodes().addClass("focus").removeClass("dim");
      cy.animate({ fit: { eles: edge.union(edge.connectedNodes()), padding: 80 }, duration: 280 });
    }
  });
}

export function CryptoMapPage() {
  const { sessionId, online } = useSessionScope();
  const ref = useRef<HTMLDivElement>(null);
  const cyRef = useRef<cytoscape.Core | null>(null);
  const [empty, setEmpty] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<Relation | null>(null);
  const [relations, setRelations] = useState<Relation[]>([]);
  const [filter, setFilter] = useState<CryptoClass | "ALL">("ALL");
  const [ready, setReady] = useState(false);

  const filteredRelations = useMemo(
    () =>
      filter === "ALL"
        ? relations
        : relations.filter((r) => r.classes.includes(filter) || r.class === filter),
    [relations, filter],
  );

  const relationMatchesFilter = (rel: Relation, f: CryptoClass | "ALL") =>
    f === "ALL" || rel.classes.includes(f) || rel.class === f;

  useEffect(() => {
    let cy: cytoscape.Core | undefined;
    let cancelled = false;
    setEmpty(false);
    setError(null);
    setSelected(null);
    setReady(false);
    setRelations([]);

    // Tear down any previous instance immediately.
    if (cyRef.current) {
      cyRef.current.destroy();
      cyRef.current = null;
    }

    void (async () => {
      if (!online) {
        setError("Service offline.");
        setEmpty(true);
        return;
      }
      if (!sessionId) {
        setEmpty(true);
        return;
      }
      try {
        const flows = await client.flows(sessionId);
        if (cancelled) return;
        const graph = buildGraph(flows);
        setRelations(graph.edges);
        if (graph.nodes.length === 0 || graph.edges.length === 0) {
          setEmpty(true);
          return;
        }
        setEmpty(false);

        // Wait a frame so the container is laid out (not zero-sized).
        await new Promise<void>((r) => requestAnimationFrame(() => r()));
        if (cancelled || !ref.current) return;

        const el = ref.current;
        if (el.clientWidth < 40 || el.clientHeight < 40) {
          // Panel may still be mounting — retry once.
          await new Promise((r) => setTimeout(r, 50));
          if (cancelled || !ref.current) return;
        }

        const maxPkt = Math.max(1, ...graph.edges.map((e) => e.packets));
        const hubId =
          graph.nodes.reduce<(typeof graph.nodes)[0] | null>((best, n) => {
            if (!best || n.degree > best.degree) return n;
            return best;
          }, null)?.id ?? null;

        cy = cytoscape({
          container: ref.current,
          elements: [
            ...graph.nodes.map((n) => {
              const isHub = n.id === hubId;
              const related = graph.edges.filter(
                (e) => e.source === n.id || e.target === n.id,
              );
              const present = new Set<CryptoClass>();
              for (const e of related) present.add(paintClassForAllMap(e));
              let cls: CryptoClass = n.class;
              for (const c of ALL_MAP_PAINT_PRIORITY) {
                if (present.has(c)) {
                  cls = c;
                  break;
                }
              }
              return {
                data: {
                  id: n.id,
                  label: n.label,
                  cls: isHub ? "HUB" : cls,
                  hub: isHub,
                  risk: n.risk,
                  size: isHub
                    ? Math.min(72, 36 + n.degree * 4)
                    : Math.min(64, 26 + n.degree * 6),
                },
              };
            }),
            ...graph.edges.map((e) => {
              const cls = paintClassForAllMap(e);
              return {
                data: {
                  id: e.id,
                  source: e.source,
                  target: e.target,
                  cls,
                  label: e.algorithms[0] ?? e.protocols[0] ?? "",
                  packets: e.packets,
                  width: 1.5 + (e.packets / maxPkt) * 6,
                  rel: e,
                },
              };
            }),
          ],
          style: [
            {
              selector: "node",
              style: {
                label: "data(label)",
                color: "#dbe7ff",
                "font-size": 11,
                "font-family": "IBM Plex Mono, monospace",
                "background-color": (ele: cytoscape.NodeSingular) => {
                  if (ele.data("hub")) return "#f8fafc";
                  return (
                    CRYPTO_COLORS[(ele.data("cls") as CryptoClass) ?? "UNKNOWN"] ??
                    "#94a3b8"
                  );
                },
                "border-width": 3,
                "border-color": (ele: cytoscape.NodeSingular) =>
                  ele.data("hub") ? "#cbd5e1" : "#0b1220",
                width: "data(size)",
                height: "data(size)",
                "text-valign": "bottom",
                "text-margin-y": 8,
                "text-outline-width": 2,
                "text-outline-color": "#0b1220",
                "overlay-padding": 6,
              },
            },
            {
              selector: "node:selected",
              style: {
                "border-color": "#2dd4bf",
                "border-width": 4,
              },
            },
            {
              selector: "edge",
              style: {
                width: "data(width)",
                "curve-style": "bezier",
                "control-point-step-size": 40,
                "target-arrow-shape": "triangle",
                "arrow-scale": 0.9,
                "line-color": (ele: cytoscape.EdgeSingular) =>
                  CRYPTO_COLORS[(ele.data("cls") as CryptoClass) ?? "UNKNOWN"] ?? "#94a3b8",
                "target-arrow-color": (ele: cytoscape.EdgeSingular) =>
                  CRYPTO_COLORS[(ele.data("cls") as CryptoClass) ?? "UNKNOWN"] ?? "#94a3b8",
                opacity: 0.85,
                label: "data(label)",
                "font-size": 9,
                "font-family": "IBM Plex Mono, monospace",
                color: "#9fb0d0",
                "text-rotation": "autorotate",
                "text-margin-y": -6,
                "text-outline-width": 2,
                "text-outline-color": "#0b1220",
              },
            },
            {
              selector: "edge:selected",
              style: {
                opacity: 1,
                width: (ele: cytoscape.EdgeSingular) => Number(ele.data("width")) + 2,
                "line-color": "#e8eefc",
                "target-arrow-color": "#e8eefc",
              },
            },
            {
              selector: ".dim",
              style: { opacity: 0.15 },
            },
            {
              selector: ".focus",
              style: { opacity: 1 },
            },
          ],
          layout: {
            name: "fcose",
            animate: false,
            padding: 48,
            quality: "default",
            randomize: true,
            nodeRepulsion: 4500,
            idealEdgeLength: 120,
            edgeElasticity: 0.45,
            nestingFactor: 0.1,
            gravity: 0.25,
            numIter: 2500,
            tile: true,
            fit: true,
          } as cytoscape.LayoutOptions,
        });

        const onLayoutStop = () => {
          if (cancelled || !cy) return;
          cy.resize();
          cy.fit(undefined, 48);
          setReady(true);
        };
        cy.one("layoutstop", onLayoutStop);
        // Fallback if layoutstop never fires (some fcose builds).
        window.setTimeout(() => {
          if (cancelled || !cy || cy.destroyed()) return;
          cy.resize();
          cy.fit(undefined, 48);
          setReady(true);
        }, 400);

        cy.on("tap", "edge", (evt) => {
          const rel = evt.target.data("rel") as Relation | undefined;
          if (!rel || !cy) return;
          setSelected(rel);
          focusRelation(cy, rel);
        });
        cy.on("tap", "node", (evt) => {
          const graph = cy;
          if (!graph) return;
          graph.elements().addClass("dim").removeClass("focus");
          evt.target.addClass("focus").removeClass("dim");
          const edges = evt.target.connectedEdges(":visible");
          edges.addClass("focus").removeClass("dim");
          edges.connectedNodes().addClass("focus").removeClass("dim");
          const edge = edges[0];
          setSelected(edge ? (edge.data("rel") as Relation) : null);
        });
        cy.on("tap", (evt) => {
          const graph = cy;
          if (!graph) return;
          if (evt.target === graph) {
            graph.elements().removeClass("dim").removeClass("focus");
            setSelected(null);
          }
        });

        cyRef.current = cy;
      } catch (e) {
        if (!cancelled) {
          setError(errText(e));
          setEmpty(true);
        }
      }
    })();

    return () => {
      cancelled = true;
      if (cy) {
        cy.destroy();
      }
      if (cyRef.current && cyRef.current === cy) {
        cyRef.current = null;
      } else if (cyRef.current && !cy) {
        cyRef.current.destroy();
        cyRef.current = null;
      }
    };
  }, [sessionId, online]);

  useEffect(() => {
    const cy = cyRef.current;
    if (!cy || cy.destroyed() || !ready) return;

    cy.batch(() => {
      cy.edges().forEach((e) => {
        const rel = e.data("rel") as Relation | undefined;
        const show = !!rel && relationMatchesFilter(rel, filter);
        e.style("display", show ? "element" : "none");
        if (!show) {
          e.removeClass("focus").removeClass("dim");
          return;
        }
        // All map: prefer PQC (green) / HYBRID (blue) / UNENCRYPTED (red) from classes[].
        const paintClass: CryptoClass =
          filter !== "ALL" ? filter : paintClassForAllMap(rel!);
        const color = CRYPTO_COLORS[paintClass] ?? CRYPTO_COLORS.UNKNOWN;
        e.style("line-color", color);
        e.style("target-arrow-color", color);
        if (filter === "ALL") {
          e.style("opacity", 1);
          e.style("width", Math.max(2.5, Number(e.data("width")) || 2));
          e.data("cls", paintClass);
        } else {
          e.style("opacity", 0.9);
          e.style("width", Number(e.data("width")) || 2);
        }
      });
      cy.nodes().forEach((n) => {
        if (n.data("hub")) {
          n.style("display", "element");
          n.style("background-color", "#f8fafc");
          n.style("border-color", "#cbd5e1");
          n.style("border-width", 3);
          n.style("opacity", 1);
          return;
        }
        if (filter === "ALL") {
          n.style("display", "element");
          const present = new Set<CryptoClass>();
          n.connectedEdges().forEach((edge) => {
            const rel = edge.data("rel") as Relation | undefined;
            if (!rel) return;
            for (const c of rel.classes?.length ? rel.classes : [rel.class]) present.add(c);
            present.add(paintClassForAllMap(rel));
          });
          let cls: CryptoClass = (n.data("cls") as CryptoClass) ?? "UNKNOWN";
          for (const c of ALL_MAP_PAINT_PRIORITY) {
            if (present.has(c)) {
              cls = c;
              break;
            }
          }
          const color = CRYPTO_COLORS[cls] ?? CRYPTO_COLORS.UNKNOWN;
          n.style("background-color", color);
          n.style("border-color", color);
          n.style("border-width", 3);
          n.style("opacity", 1);
          return;
        }
        const visible =
          n.connectedEdges().filter((e) => e.style("display") !== "none").length > 0;
        n.style("display", visible ? "element" : "none");
        if (!visible) {
          n.removeClass("focus").removeClass("dim");
          return;
        }
        n.style("background-color", CRYPTO_COLORS[filter] ?? CRYPTO_COLORS.UNKNOWN);
        n.style("border-color", "#0b1220");
        n.style("border-width", 3);
      });
    });

    setSelected((prev) => (prev && relationMatchesFilter(prev, filter) ? prev : null));

    const visible = cy.elements().filter((ele) => ele.style("display") !== "none");
    if (visible.nonempty()) {
      cy.animate({ fit: { eles: visible, padding: 56 }, duration: 250 });
    }
  }, [filter, ready, relations]);

  return (
    <div>
      <PageHeader
        title="Crypto Map"
        actions={
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={() => setFilter("ALL")}
              className={`rounded-lg px-2.5 py-1.5 text-xs font-medium transition ${
                filter === "ALL"
                  ? "bg-mist-100/15 text-mist-100 ring-1 ring-mist-300/40"
                  : "border border-ink-600 bg-ink-900 text-mist-400 hover:bg-ink-800"
              }`}
            >
              All
            </button>
            {(Object.keys(CRYPTO_COLORS) as CryptoClass[]).map((k) => {
              const color = CRYPTO_COLORS[k];
              const active = filter === k;
              return (
                <button
                  key={k}
                  type="button"
                  onClick={() => setFilter(k)}
                  className="inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-semibold transition"
                  style={{
                    color,
                    background: active ? `${color}28` : `${color}10`,
                    border: `1px solid ${active ? `${color}99` : `${color}44`}`,
                    boxShadow: active ? `0 0 0 1px ${color}55` : undefined,
                  }}
                >
                  <span className="size-2 rounded-full" style={{ background: color }} />
                  {k}
                </button>
              );
            })}
          </div>
        }
      />
      {error ? (
        <Panel className="mb-4 border-danger/40 p-3 text-sm text-danger">{error}</Panel>
      ) : null}

      <div className="grid gap-6 xl:grid-cols-[1.7fr_1fr]">
        <Panel className="relative overflow-hidden">
          {/* Keep container always mounted & sized — hiding it breaks Cytoscape. */}
          <div ref={ref} className="h-[620px] w-full" />
          {empty ? (
            <div className="absolute inset-0 flex items-center justify-center bg-ink-900/80 text-sm text-mist-500">
              No host relations in this session.
            </div>
          ) : null}
          <div className="pointer-events-none absolute bottom-3 left-3 flex flex-wrap gap-2 rounded-lg bg-ink-950/70 px-3 py-2 text-[11px] text-mist-300 backdrop-blur">
            {(Object.keys(CRYPTO_COLORS) as CryptoClass[]).map((k) => {
              const color = CRYPTO_COLORS[k];
              const dimmed = filter !== "ALL" && filter !== k;
              return (
                <span
                  key={k}
                  className="inline-flex items-center gap-1.5"
                  style={{ opacity: dimmed ? 0.35 : 1, color }}
                >
                  <span className="size-2 rounded-full" style={{ background: color }} />
                  {k}
                </span>
              );
            })}
          </div>
        </Panel>

        <Panel className="p-5">
          <h2 className="mb-3 text-sm font-medium">Relation</h2>
          {!selected ? (
            <p className="text-sm text-mist-500">Select a link or host to inspect the crypto path.</p>
          ) : (
            <div className="space-y-4">
              <div>
                <div className="font-mono text-sm text-mist-100">
                  {selected.source} ↔ {selected.target}
                </div>
                <div className="mt-2">
                  <CryptoBadge cryptoClass={selected.class} />
                </div>
              </div>
              <dl className="grid grid-cols-2 gap-3 text-sm">
                <div>
                  <dt className="text-[10px] uppercase text-mist-500">Flows</dt>
                  <dd className="font-semibold">{selected.flows}</dd>
                </div>
                <div>
                  <dt className="text-[10px] uppercase text-mist-500">Packets</dt>
                  <dd className="font-semibold">{selected.packets}</dd>
                </div>
              </dl>
              <div>
                <div className="mb-1 text-[10px] uppercase text-mist-500">Protocols</div>
                <div className="flex flex-wrap gap-1.5">
                  {selected.protocols.map((p) => (
                    <span key={p} className="rounded bg-ink-800 px-2 py-0.5 font-mono text-xs">
                      {p}
                    </span>
                  ))}
                </div>
              </div>
              <div>
                <div className="mb-1 text-[10px] uppercase text-mist-500">Algorithms</div>
                <div className="flex flex-wrap gap-1.5">
                  {selected.algorithms.length === 0 ? (
                    <span className="text-sm text-mist-500">
                      {emptyAlgoLabel(selected.class)}
                    </span>
                  ) : (
                    selected.algorithms.map((a) => (
                      <span
                        key={a}
                        className="rounded border border-ink-600 bg-ink-800 px-2 py-0.5 font-mono text-xs text-signal"
                      >
                        {a}
                      </span>
                    ))
                  )}
                </div>
              </div>
            </div>
          )}

          <div className="mt-6 border-t border-ink-700 pt-4">
            <div className="mb-2 text-[10px] uppercase text-mist-500">
              Top relations ({filteredRelations.length})
            </div>
            <ul className="max-h-[280px] space-y-2 overflow-auto text-xs">
              {[...filteredRelations]
                .sort((a, b) => b.packets - a.packets)
                .slice(0, 12)
                .map((r) => (
                  <li key={r.id}>
                    <button
                      type="button"
                      onClick={() => {
                        setSelected(r);
                        const cy = cyRef.current;
                        if (cy && !cy.destroyed()) focusRelation(cy, r);
                      }}
                      className={`w-full rounded-lg border px-3 py-2 text-left ${
                        selected?.id === r.id
                          ? "border-signal/50 bg-signal/10"
                          : "border-ink-700 bg-ink-900/50 hover:border-ink-500"
                      }`}
                    >
                      <div className="font-mono text-mist-200">
                        {r.source} ↔ {r.target}
                      </div>
                      <div className="mt-1 text-mist-500">
                        {r.class} · {r.packets} pkts · {r.algorithms[0] ?? r.protocols[0]}
                      </div>
                    </button>
                  </li>
                ))}
            </ul>
          </div>
        </Panel>
      </div>
    </div>
  );
}
