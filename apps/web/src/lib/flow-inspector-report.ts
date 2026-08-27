import type {
  ActivityLog,
  CryptoIntelligenceResult,
  EncryptionStrengthReport,
  Flow,
  HandshakeEvent,
  KeyTrialReport,
  PacketView,
} from "@pqc-dump/shared";
import { downloadBytes, formatBytes } from "@/lib/utils";

export type FlowReportFormat = "txt" | "docx" | "pdf";
export { downloadBytes };

type ReportInput = {
  flow: Flow;
  handshake: HandshakeEvent[];
  packets: PacketView[];
  strength: EncryptionStrengthReport | null;
  strengthLoading: boolean;
  strengthError: string | null;
  keyTrial: KeyTrialReport | null;
  keyTrialLoading: boolean;
  keyTrialError: string | null;
  cryptoIntel: CryptoIntelligenceResult | null;
  cryptoIntelLoading: boolean;
  cryptoIntelError: string | null;
  workLogs: ActivityLog[];
  pktNote: string | null;
};

type Section = { title: string; lines: string[] };

function dash(value: string | number | null | undefined): string {
  if (value == null || value === "") return "Not available";
  return String(value);
}

function algLine(a: { name: string; family?: string; is_pqc?: boolean; is_hybrid?: boolean; is_classical?: boolean }): string {
  const flags = [
    a.is_hybrid ? "hybrid" : null,
    a.is_pqc ? "pqc" : null,
    a.is_classical ? "classical" : null,
  ].filter(Boolean);
  return flags.length ? `${a.name} (${flags.join(", ")})` : a.name;
}

function buildSections(input: ReportInput): Section[] {
  const { flow } = input;
  const crypto = flow.crypto;
  const kex = crypto?.key_exchange ?? [];
  const auth = crypto?.authentication ?? [];
  const bulk = crypto?.bulk_encryption ?? [];
  const evidence = crypto?.evidence ?? [];

  const overview: string[] = [
    `Flow ID: ${flow.id}`,
    `Session ID: ${flow.session_id}`,
    `Source: ${flow.flow.src.ip}:${flow.flow.src.port}`,
    `Destination: ${flow.flow.dst.ip}:${flow.flow.dst.port}`,
    `Protocol: ${dash(flow.flow.protocol)}`,
    `Service: ${dash(flow.service_name ?? flow.flow.protocol)}`,
    `Packets: ${flow.packet_count}`,
    `Data size: ${formatBytes(flow.byte_count)} (${flow.byte_count} bytes)`,
    `Latency: ${flow.latency_ms != null ? `${flow.latency_ms.toFixed(1)} ms` : "Not available"}`,
    `First seen: ${dash(flow.first_seen)}`,
    `Last seen: ${dash(flow.last_seen)}`,
    `Hostname: ${dash(flow.flow.src.hostname ?? flow.flow.dst.hostname)}`,
  ];

  const classification: string[] = [
    `Class: ${dash(crypto?.class)}`,
    `Confidence: ${dash(crypto?.confidence)}`,
    `Risk score: ${crypto?.risk_score != null ? crypto.risk_score.toFixed(2) : "Not available"}`,
  ];

  const algorithms: string[] = [
    `Identified count: ${kex.length + auth.length + bulk.length}`,
    "",
    "Key exchange:",
    ...(kex.length ? kex.map((a) => `  - ${algLine(a)}`) : ["  Not available"]),
    "",
    "Authentication:",
    ...(auth.length ? auth.map((a) => `  - ${algLine(a)}`) : ["  Not available"]),
    "",
    "Bulk encryption:",
    ...(bulk.length ? bulk.map((a) => `  - ${algLine(a)}`) : ["  Not available"]),
  ];

  const strengthLines: string[] = [];
  if (input.strengthLoading) {
    strengthLines.push("Status: testing (not yet available)");
  } else if (input.strengthError) {
    strengthLines.push(`Status: failed — ${input.strengthError}`);
  } else if (!input.strength) {
    strengthLines.push("Not available");
  } else {
    const s = input.strength;
    strengthLines.push(
      `Overall grade: ${dash(s.overall_grade)}`,
      `Overall score: ${s.overall_score}`,
      `Weakest link: ${dash(s.weakest_link)}`,
      `Content outcome: ${dash(s.content_outcome)}`,
      `Content preview: ${dash(s.content_preview)}`,
      `Engine: ${dash(s.engine_mode)} v${dash(s.engine_version)}`,
      `Tested at: ${dash(s.tested_at)}`,
    );
    if (s.stages?.length) {
      strengthLines.push("", "Stages:");
      for (const st of s.stages) {
        strengthLines.push(`  ${st.step}. ${st.name} [${st.status}] ${st.detail}`);
      }
    }
    if (s.findings?.length) {
      strengthLines.push("", "Findings:");
      for (const f of s.findings) {
        strengthLines.push(`  - ${f.algorithm} (${f.role}): ${f.tier}, score ${f.score}`);
        for (const n of f.notes ?? []) strengthLines.push(`      ${n}`);
      }
    }
    if (s.recommendations?.length) {
      strengthLines.push("", "Recommendations:");
      for (const r of s.recommendations) strengthLines.push(`  - ${r}`);
    }
  }

  const keyTrialLines: string[] = [];
  if (input.keyTrialLoading) {
    keyTrialLines.push("Status: testing (not yet available)");
  } else if (input.keyTrialError) {
    keyTrialLines.push(`Status: failed — ${input.keyTrialError}`);
  } else if (!input.keyTrial) {
    keyTrialLines.push("Not available");
  } else {
    const k = input.keyTrial;
    keyTrialLines.push(
      `Capture outcome: ${dash(k.capture_outcome)}`,
      `Session-key match: ${k.session_key_match ? "yes" : "no"}`,
      `Class: ${dash(k.crypto_class)}`,
      `Tested at: ${dash(k.tested_at)}`,
      `Recovered content: ${dash(k.recovered_content)}`,
    );
    if (k.keys?.length) {
      keyTrialLines.push("", "Keys:");
      for (const key of k.keys) {
        keyTrialLines.push(
          `  - ${key.role} / ${key.algorithm} · ${key.key_bytes} bytes · ${key.construction} · ${key.fingerprint}`,
        );
      }
    }
    if (k.steps?.length) {
      keyTrialLines.push("", "Steps:");
      for (const step of k.steps) {
        keyTrialLines.push(`  - ${step.name} [${step.status}] ${step.detail}`);
      }
    }
  }

  const intelLines: string[] = [];
  if (input.cryptoIntelLoading) {
    intelLines.push("Status: analyzing (not yet available)");
  } else if (input.cryptoIntelError) {
    intelLines.push(`Status: failed — ${input.cryptoIntelError}`);
  } else if (!input.cryptoIntel) {
    intelLines.push("Not available");
  } else {
    const i = input.cryptoIntel;
    intelLines.push(
      `Enabled: ${i.enabled ? "yes" : "no"}`,
      `Primary class (unchanged): ${dash(i.primary_class)}`,
      `Encryption state: ${dash(i.encryption_state)}`,
      `Confidence: ${dash(i.confidence)}`,
      `Protocol: ${dash(i.protocol)}`,
      `Handshake: ${dash(i.handshake_status)}`,
      `Decryption: ${dash(i.decryption_status)} — ${dash(i.decryption_reason)}`,
      `Engine: v${dash(i.engine_version)} · KB v${dash(i.knowledge_base_version)}`,
      `Candidate fingerprint: ${dash(i.candidate_fingerprint_id)}`,
      `Analyzed at: ${dash(i.analyzed_at)}`,
    );
    if (i.confidence_reasons?.length) {
      intelLines.push("", "Confidence reasons:");
      for (const r of i.confidence_reasons) intelLines.push(`  - ${r}`);
    }
    if (i.fingerprints?.length) {
      intelLines.push("", "Fingerprints:");
      for (const fp of i.fingerprints) {
        intelLines.push(`  - ${fp.id} ${fp.name} [${fp.status}] ${fp.confidence}`);
      }
    }
    if (i.key_exchange?.length || i.pqc_algorithms?.length) {
      intelLines.push("", "Annotated algorithms:");
      for (const a of i.key_exchange ?? []) intelLines.push(`  - kex ${a.name} (${a.id})`);
      for (const a of i.pqc_algorithms ?? []) intelLines.push(`  - pqc ${a.name} (${a.id})`);
      for (const a of i.bulk_encryption ?? []) intelLines.push(`  - bulk ${a.name} (${a.id})`);
    }
  }

  const evidenceLines: string[] = evidence.length
    ? evidence.flatMap((e) => {
        const block = [
          `- ${e.summary}`,
          `    kind: ${e.kind} · confidence: ${e.confidence}${
            e.packet_number != null ? ` · packet #${e.packet_number}` : ""
          }`,
        ];
        for (const field of e.fields ?? []) {
          block.push(`    ${field.name}: ${field.value}`);
        }
        return block;
      })
    : ["No evidence packets recorded."];

  const handshakeLines: string[] = input.handshake.length
    ? input.handshake.map((h) => {
        const extra = (h.details ?? []).map(([k, v]) => `${k}=${v}`).join("; ");
        return `${h.seq}. [${h.timestamp}] ${h.direction} ${h.message}${
          h.packet_number != null ? ` · pkt #${h.packet_number}` : ""
        }${extra ? ` · ${extra}` : ""}`;
      })
    : ["No handshake events recorded."];

  const packetLines: string[] = [];
  if (input.pktNote) packetLines.push(input.pktNote);
  if (!input.packets.length) {
    packetLines.push("No packets listed for this flow.");
  } else {
    packetLines.push(`Listed packets: ${input.packets.length}`);
    for (const p of input.packets) {
      packetLines.push(
        `#${p.number} ${p.timestamp ?? ""} ${p.protocol} ${p.src} → ${p.dst} len=${p.length ?? "—"} ${p.content_kind ?? ""}`,
      );
      packetLines.push(`    ${p.summary}`);
      if (p.content_text) packetLines.push(`    content: ${p.content_text}`);
      if (p.encryption_note) packetLines.push(`    note: ${p.encryption_note}`);
    }
  }

  const logLines: string[] = input.workLogs.length
    ? input.workLogs.map((l) => `[${l.ts}] ${l.level} ${l.source}: ${l.message}`)
    : ["No inspect / key-trial log lines recorded."];

  return [
    { title: "Overview", lines: overview },
    { title: "Classification", lines: classification },
    { title: "Algorithms", lines: algorithms },
    { title: "Encryption strength", lines: strengthLines },
    { title: "Key trial", lines: keyTrialLines },
    { title: "Crypto Intelligence (annotate-only)", lines: intelLines },
    { title: "Evidence", lines: evidenceLines },
    { title: "Handshake timeline", lines: handshakeLines },
    { title: "Packets", lines: packetLines },
    { title: "Inspect & key-trial log", lines: logLines },
  ];
}

export function buildFlowInspectorTxt(input: ReportInput): string {
  const generated = new Date().toISOString();
  const parts = [
    "PQC Dump — Flow Inspector Report",
    `Generated: ${generated}`,
    "",
  ];
  for (const section of buildSections(input)) {
    parts.push(section.title);
    parts.push("=".repeat(section.title.length));
    parts.push(...section.lines);
    parts.push("");
  }
  return parts.join("\n");
}

function xmlEscape(s: string): string {
  return s
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function crc32(data: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < data.length; i++) {
    c ^= data[i];
    for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (c & 1 ? 0xedb88320 : 0);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function u16(n: number): Uint8Array {
  const b = new Uint8Array(2);
  new DataView(b.buffer).setUint16(0, n, true);
  return b;
}

function u32(n: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, true);
  return b;
}

function concat(parts: Uint8Array[]): Uint8Array {
  const len = parts.reduce((s, p) => s + p.length, 0);
  const out = new Uint8Array(len);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

function zipStore(files: { name: string; data: Uint8Array }[]): Uint8Array {
  const locals: Uint8Array[] = [];
  const centrals: Uint8Array[] = [];
  let offset = 0;
  for (const file of files) {
    const name = new TextEncoder().encode(file.name);
    const crc = crc32(file.data);
    const local = concat([
      u32(0x04034b50),
      u16(20),
      u16(0),
      u16(0),
      u16(0),
      u16(0),
      u32(crc),
      u32(file.data.length),
      u32(file.data.length),
      u16(name.length),
      u16(0),
      name,
      file.data,
    ]);
    const central = concat([
      u32(0x02014b50),
      u16(20),
      u16(20),
      u16(0),
      u16(0),
      u16(0),
      u16(0),
      u32(crc),
      u32(file.data.length),
      u32(file.data.length),
      u16(name.length),
      u16(0),
      u16(0),
      u16(0),
      u16(0),
      u32(0),
      u32(offset),
      name,
    ]);
    locals.push(local);
    centrals.push(central);
    offset += local.length;
  }
  const localBlob = concat(locals);
  const centralBlob = concat(centrals);
  const eocd = concat([
    u32(0x06054b50),
    u16(0),
    u16(0),
    u16(files.length),
    u16(files.length),
    u32(centralBlob.length),
    u32(localBlob.length),
    u16(0),
  ]);
  return concat([localBlob, centralBlob, eocd]);
}

export function buildFlowInspectorDocx(input: ReportInput): Uint8Array {
  const sections = buildSections(input);
  const paragraphs: string[] = [
    `<w:p><w:pPr><w:pStyle w:val="Title"/></w:pPr><w:r><w:t>PQC Dump — Flow Inspector Report</w:t></w:r></w:p>`,
    `<w:p><w:r><w:t>Generated: ${xmlEscape(new Date().toISOString())}</w:t></w:r></w:p>`,
  ];
  for (const section of sections) {
    paragraphs.push(
      `<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>${xmlEscape(section.title)}</w:t></w:r></w:p>`,
    );
    for (const line of section.lines) {
      paragraphs.push(
        `<w:p><w:r><w:rPr><w:rFonts w:ascii="Consolas" w:hAnsi="Consolas"/></w:rPr><w:t xml:space="preserve">${xmlEscape(line || " ")}</w:t></w:r></w:p>`,
      );
    }
  }
  const documentXml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    ${paragraphs.join("\n")}
    <w:sectPr><w:pgSz w:w="12240" w:h="15840"/><w:pgMar w:top="1080" w:right="1080" w:bottom="1080" w:left="1080"/></w:sectPr>
  </w:body>
</w:document>`;
  const contentTypes = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>
</Types>`;
  const rels = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>`;
  const docRels = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
</Relationships>`;
  const styles = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:rPr><w:b/><w:sz w:val="36"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:rPr><w:b/><w:sz w:val="28"/></w:rPr></w:style>
</w:styles>`;
  const enc = new TextEncoder();
  return zipStore([
    { name: "[Content_Types].xml", data: enc.encode(contentTypes) },
    { name: "_rels/.rels", data: enc.encode(rels) },
    { name: "word/document.xml", data: enc.encode(documentXml) },
    { name: "word/_rels/document.xml.rels", data: enc.encode(docRels) },
    { name: "word/styles.xml", data: enc.encode(styles) },
  ]);
}

function pdfEscape(s: string): string {
  return s
    .replace(/[^\x20-\x7E]/g, "?")
    .replaceAll("\\", "\\\\")
    .replaceAll("(", "\\(")
    .replaceAll(")", "\\)");
}

function wrapLine(line: string, width = 92): string[] {
  if (!line) return [""];
  const out: string[] = [];
  let rest = line;
  while (rest.length > width) {
    let cut = rest.lastIndexOf(" ", width);
    if (cut < 20) cut = width;
    out.push(rest.slice(0, cut));
    rest = rest.slice(cut).trimStart();
  }
  out.push(rest);
  return out;
}

export function buildFlowInspectorPdf(input: ReportInput): Uint8Array {
  const sections = buildSections(input);
  const lines: { text: string; heading: boolean }[] = [
    { text: "PQC Dump — Flow Inspector Report", heading: true },
    { text: `Generated: ${new Date().toISOString()}`, heading: false },
    { text: "", heading: false },
  ];
  for (const section of sections) {
    lines.push({ text: section.title, heading: true });
    for (const line of section.lines) {
      for (const w of wrapLine(line)) lines.push({ text: w, heading: false });
    }
    lines.push({ text: "", heading: false });
  }

  const pageW = 612;
  const pageH = 792;
  const left = 54;
  const top = 742;
  const bottom = 54;
  const bodySize = 10;
  const headSize = 13;
  const bodyLead = 13;
  const headLead = 18;

  type Page = string[];
  const pages: Page[] = [];
  let ops: string[] = [];
  let y = top;
  const flush = () => {
    pages.push(ops);
    ops = [];
    y = top;
  };
  for (const line of lines) {
    const lead = line.heading ? headLead : bodyLead;
    if (y - lead < bottom) flush();
    const size = line.heading ? headSize : bodySize;
    const font = line.heading ? "F2" : "F1";
    ops.push("BT");
    ops.push(`/${font} ${size} Tf`);
    ops.push(`${left} ${y} Td`);
    ops.push(`(${pdfEscape(line.text)}) Tj`);
    ops.push("ET");
    y -= lead;
  }
  if (ops.length) flush();

  const objs: string[] = [];
  objs.push("<< /Type /Catalog /Pages 2 0 R >>");
  const pageIds: number[] = [];
  const fontF1 = 3;
  const fontF2 = 4;
  objs.push(""); // placeholder pages obj index 2 later
  objs.push("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>");
  objs.push("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>");

  const contentIds: number[] = [];
  for (const pageOps of pages) {
    const stream = pageOps.join("\n");
    contentIds.push(objs.length + 1);
    objs.push(`<< /Length ${stream.length} >>\nstream\n${stream}\nendstream`);
    pageIds.push(objs.length + 1);
    const contentId = contentIds[contentIds.length - 1];
    objs.push(
      `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${pageW} ${pageH}] /Resources << /Font << /F1 ${fontF1} 0 R /F2 ${fontF2} 0 R >> >> /Contents ${contentId} 0 R >>`,
    );
  }
  objs[1] = `<< /Type /Pages /Kids [${pageIds.map((id) => `${id} 0 R`).join(" ")}] /Count ${pageIds.length} >>`;

  let pdf = "%PDF-1.4\n";
  const offsets = [0];
  for (let i = 0; i < objs.length; i++) {
    offsets.push(pdf.length);
    pdf += `${i + 1} 0 obj\n${objs[i]}\nendobj\n`;
  }
  const xrefAt = pdf.length;
  pdf += `xref\n0 ${objs.length + 1}\n`;
  pdf += "0000000000 65535 f \n";
  for (let i = 1; i < offsets.length; i++) {
    pdf += `${String(offsets[i]).padStart(10, "0")} 00000 n \n`;
  }
  pdf += `trailer << /Size ${objs.length + 1} /Root 1 0 R >>\nstartxref\n${xrefAt}\n%%EOF\n`;
  return new TextEncoder().encode(pdf);
}

export function flowReportFilename(flowId: string, format: FlowReportFormat): string {
  const id = flowId.slice(0, 8);
  return `pqc-dump-flow-${id}.${format}`;
}
