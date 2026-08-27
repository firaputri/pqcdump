// Convert a Markdown doc into a styled, print-ready HTML file.
// Usage: node scripts/md-to-html.mjs <input.md> <output.html> [title]

import { readFileSync, writeFileSync } from "node:fs";
import { basename } from "node:path";

const [input, output, titleArg] = process.argv.slice(2);
if (!input || !output) {
  console.error("usage: node scripts/md-to-html.mjs <input.md> <output.html> [title]");
  process.exit(1);
}

const src = readFileSync(input, "utf8");
const title = titleArg ?? basename(input, ".md");

const escapeHtml = (s) =>
  s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

function inline(text) {
  let s = escapeHtml(text);
  s = s.replace(/`([^`]+)`/g, "<code>$1</code>");
  s = s.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
  s = s.replace(/(^|[\s(])\*([^*\n]+)\*/g, "$1<em>$2</em>");
  s = s.replace(/\[([^\]]+)\]\(([^)]+)\)/g, '<a href="$2">$1</a>');
  return s;
}

const slug = (s) =>
  s
    .toLowerCase()
    .replace(/[^\w\s-]/g, "")
    .trim()
    .replace(/\s+/g, "-");

const lines = src.split(/\r?\n/);
const out = [];
const toc = [];

let i = 0;
let inCode = false;
let codeBuf = [];

const splitRow = (line) =>
  line
    .replace(/^\s*\|/, "")
    .replace(/\|\s*$/, "")
    .split("|")
    .map((c) => c.trim());

const isTableSep = (line) => /^\s*\|?[\s:-]*-[-\s:|]*\|?\s*$/.test(line) && line.includes("-");

function closeLists(stack) {
  while (stack.length) out.push(`</${stack.pop()}>`);
}

const listStack = [];

while (i < lines.length) {
  const line = lines[i];

  if (/^```/.test(line)) {
    if (inCode) {
      out.push(`<pre><code>${escapeHtml(codeBuf.join("\n"))}</code></pre>`);
      codeBuf = [];
      inCode = false;
    } else {
      closeLists(listStack);
      inCode = true;
    }
    i++;
    continue;
  }

  if (inCode) {
    codeBuf.push(line);
    i++;
    continue;
  }

  if (/^\s*$/.test(line)) {
    closeLists(listStack);
    i++;
    continue;
  }

  if (/^---+\s*$/.test(line)) {
    closeLists(listStack);
    out.push('<hr class="section-break"/>');
    i++;
    continue;
  }

  const heading = line.match(/^(#{1,6})\s+(.*)$/);
  if (heading) {
    closeLists(listStack);
    const level = heading[1].length;
    const text = heading[2].replace(/\s*#+\s*$/, "");
    const id = slug(text);
    if (level === 2) toc.push({ id, text });
    out.push(`<h${level} id="${id}">${inline(text)}</h${level}>`);
    i++;
    continue;
  }

  // Table
  if (line.includes("|") && isTableSep(lines[i + 1] ?? "")) {
    closeLists(listStack);
    const header = splitRow(line);
    i += 2;
    const body = [];
    while (i < lines.length && lines[i].includes("|") && !/^\s*$/.test(lines[i])) {
      body.push(splitRow(lines[i]));
      i++;
    }
    out.push('<div class="table-wrap"><table><thead><tr>');
    for (const h of header) out.push(`<th>${inline(h)}</th>`);
    out.push("</tr></thead><tbody>");
    for (const row of body) {
      out.push("<tr>");
      for (let c = 0; c < header.length; c++) out.push(`<td>${inline(row[c] ?? "")}</td>`);
      out.push("</tr>");
    }
    out.push("</tbody></table></div>");
    continue;
  }

  if (/^>\s?/.test(line)) {
    closeLists(listStack);
    const buf = [];
    while (i < lines.length && /^>\s?/.test(lines[i])) {
      buf.push(lines[i].replace(/^>\s?/, ""));
      i++;
    }
    out.push(`<blockquote>${inline(buf.join(" "))}</blockquote>`);
    continue;
  }

  const checkbox = line.match(/^\s*-\s+\[([ xX])\]\s+(.*)$/);
  if (checkbox) {
    if (listStack[listStack.length - 1] !== "ul") {
      closeLists(listStack);
      out.push('<ul class="checklist">');
      listStack.push("ul");
    }
    const mark = checkbox[1].trim() ? "☑" : "☐";
    out.push(`<li><span class="box">${mark}</span> ${inline(checkbox[2])}</li>`);
    i++;
    continue;
  }

  const ul = line.match(/^\s*[-*]\s+(.*)$/);
  if (ul) {
    if (listStack[listStack.length - 1] !== "ul") {
      closeLists(listStack);
      out.push("<ul>");
      listStack.push("ul");
    }
    out.push(`<li>${inline(ul[1])}</li>`);
    i++;
    continue;
  }

  const ol = line.match(/^\s*\d+[.)]\s+(.*)$/);
  if (ol) {
    if (listStack[listStack.length - 1] !== "ol") {
      closeLists(listStack);
      out.push("<ol>");
      listStack.push("ol");
    }
    out.push(`<li>${inline(ol[1])}</li>`);
    i++;
    continue;
  }

  closeLists(listStack);
  const para = [line];
  i++;
  while (
    i < lines.length &&
    !/^\s*$/.test(lines[i]) &&
    !/^(#{1,6})\s/.test(lines[i]) &&
    !/^```/.test(lines[i]) &&
    !/^\s*[-*]\s/.test(lines[i]) &&
    !/^\s*\d+[.)]\s/.test(lines[i]) &&
    !/^>/.test(lines[i]) &&
    !/^---+\s*$/.test(lines[i]) &&
    !lines[i].includes("|")
  ) {
    para.push(lines[i]);
    i++;
  }
  out.push(`<p>${inline(para.join(" "))}</p>`);
}

if (inCode && codeBuf.length) {
  out.push(`<pre><code>${escapeHtml(codeBuf.join("\n"))}</code></pre>`);
}
closeLists(listStack);

const html = `<!DOCTYPE html>
<html lang="id"><head><meta charset="utf-8"/>
<title>${escapeHtml(title)}</title>
<style>
@page { size: A4; margin: 18mm 16mm; }
* { box-sizing: border-box; }
body {
  font-family: "Segoe UI", system-ui, sans-serif;
  color: #16202e; background: #fff;
  line-height: 1.55; font-size: 11pt; margin: 0;
}
.doc { max-width: 190mm; margin: 0 auto; }
h1 {
  font-size: 22pt; margin: 0 0 .3rem; color: #0f766e;
  border-bottom: 3px solid #0f766e; padding-bottom: .35rem;
}
h2 {
  font-size: 14pt; margin: 1.5rem 0 .55rem; color: #0b4f6c;
  border-left: 4px solid #14b8a6; padding-left: .55rem;
  page-break-after: avoid;
}
h3 { font-size: 12pt; margin: 1.1rem 0 .4rem; color: #1e3a5f; page-break-after: avoid; }
h4 { font-size: 11pt; margin: .9rem 0 .3rem; color: #334155; }
p { margin: .45rem 0; text-align: justify; }
ul, ol { margin: .45rem 0 .45rem 1.35rem; padding: 0; }
li { margin: .2rem 0; }
ul.checklist { list-style: none; margin-left: .4rem; }
ul.checklist .box { color: #0f766e; font-weight: 700; margin-right: .3rem; }
code {
  font-family: Consolas, "Courier New", monospace; font-size: .88em;
  background: #f1f5f9; border: 1px solid #e2e8f0;
  border-radius: 3px; padding: .05rem .25rem;
}
pre {
  background: #0f172a; color: #e2e8f0; border-radius: 6px;
  padding: .7rem .85rem; overflow: hidden; page-break-inside: avoid;
  font-size: .82em; line-height: 1.4;
}
pre code { background: none; border: none; color: inherit; padding: 0; font-size: 1em; }
.table-wrap { page-break-inside: avoid; margin: .6rem 0 .9rem; }
table { border-collapse: collapse; width: 100%; font-size: .9em; }
th, td { border: 1px solid #cbd5e1; padding: .35rem .5rem; text-align: left; vertical-align: top; }
th { background: #e8f5f3; color: #0b4f6c; font-weight: 600; }
tbody tr:nth-child(even) { background: #f8fafc; }
blockquote {
  margin: .7rem 0; padding: .6rem .9rem;
  background: #f0fdfa; border-left: 4px solid #14b8a6;
  color: #134e4a; page-break-inside: avoid;
}
hr.section-break { border: none; border-top: 1px solid #e2e8f0; margin: 1.2rem 0; }
a { color: #0f766e; text-decoration: none; }
strong { color: #0b2545; }
</style></head>
<body><div class="doc">
${out.join("\n")}
</div></body></html>
`;

writeFileSync(output, html, "utf8");
console.log(`wrote ${output} (${html.length} bytes, ${toc.length} sections)`);
