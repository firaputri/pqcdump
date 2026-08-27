use serde::{Deserialize, Serialize};

use crate::{CbomEntry, QuantumReadiness, ServiceSummary};

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReportFormat {
    Json,
    Csv,
    Html,
    Pdf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportBundle {
    pub title: String,
    pub generated_at: String,
    pub session_id: String,
    pub readiness: QuantumReadiness,
    pub services: Vec<ServiceSummary>,
    pub cbom: Vec<CbomEntry>,
    pub alert_count: usize,
}

impl ReportBundle {
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    pub fn to_csv(&self) -> String {
        let mut out = String::new();
        out.push_str("# readiness\n");
        out.push_str("metric,value\n");
        out.push_str(&format!("score,{:.2}\n", self.readiness.score));
        out.push_str(&format!("grade,{}\n", self.readiness.grade));
        out.push_str(&format!("pqc_pct,{:.2}\n", self.readiness.pqc_pct));
        out.push_str(&format!("hybrid_pct,{:.2}\n", self.readiness.hybrid_pct));
        out.push_str(&format!("classical_pct,{:.2}\n", self.readiness.classical_pct));
        out.push_str(&format!(
            "unencrypted_pct,{:.2}\n",
            self.readiness.unencrypted_pct
        ));
        out.push_str(&format!("unknown_pct,{:.2}\n", self.readiness.unknown_pct));
        out.push_str(&format!("alert_count,{}\n", self.alert_count));
        out.push_str(&format!("session_id,{}\n", self.session_id));
        out.push_str(&format!("generated_at,{}\n", self.generated_at));

        out.push_str("\n# services\n");
        out.push_str("name,protocol,port,endpoints,flow_count,dominant_class,avg_risk,algorithms\n");
        for s in &self.services {
            out.push_str(&format!(
                "{},{},{},{},{},{},{:.3},\"{}\"\n",
                csv_escape(&s.name),
                csv_escape(&s.protocol),
                s.port.map(|p| p.to_string()).unwrap_or_default(),
                s.endpoints,
                s.flow_count,
                s.dominant_class.as_str(),
                s.avg_risk,
                s.algorithms.join("; ")
            ));
        }

        out.push_str("\n# cbom\n");
        out.push_str("component,algorithm,family,quantum_safe,hybrid,occurrences,risk\n");
        for e in &self.cbom {
            out.push_str(&format!(
                "{},{},{},{},{},{},{:.3}\n",
                csv_escape(&e.component),
                csv_escape(&e.algorithm),
                csv_escape(&e.family),
                e.quantum_safe,
                e.hybrid,
                e.occurrences,
                e.risk
            ));
        }
        out
    }

    pub fn to_html(&self) -> String {
        let rec_rows = if self.readiness.recommendations.is_empty() {
            "<tr><td colspan=\"2\" class=\"empty\">No recommendations</td></tr>".into()
        } else {
            self.readiness
                .recommendations
                .iter()
                .enumerate()
                .map(|(i, r)| {
                    format!(
                        "<tr><td class=\"num\">{}</td><td>{}</td></tr>",
                        i + 1,
                        html_escape(r)
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
        };

        let service_rows = if self.services.is_empty() {
            "<tr><td colspan=\"6\" class=\"empty\">No services</td></tr>".into()
        } else {
            self.services
                .iter()
                .map(|s| {
                    format!(
                        "<tr><td><strong>{}</strong></td><td><span class=\"badge\">{}</span></td>\
                         <td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{:.2}</td>\
                         <td class=\"mono\">{}</td></tr>",
                        html_escape(&s.name),
                        html_escape(s.dominant_class.as_str()),
                        s.flow_count,
                        s.endpoints,
                        s.avg_risk,
                        html_escape(&s.algorithms.join(", "))
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
        };

        let cbom_rows = if self.cbom.is_empty() {
            "<tr><td colspan=\"7\" class=\"empty\">No CBOM entries</td></tr>".into()
        } else {
            self.cbom
                .iter()
                .map(|e| {
                    format!(
                        "<tr><td>{}</td><td class=\"mono\">{}</td><td>{}</td>\
                         <td class=\"num\">{}</td><td class=\"num\">{}</td>\
                         <td class=\"num\">{}</td><td class=\"num\">{:.2}</td></tr>",
                        html_escape(&e.component),
                        html_escape(&e.algorithm),
                        html_escape(&e.family),
                        e.quantum_safe,
                        e.hybrid,
                        e.occurrences,
                        e.risk
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
        };

        format!(
            r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"/>
<title>{title}</title>
<style>
@page {{ margin: 14mm; }}
:root {{
  --bg:#0b1220; --panel:#111a2b; --line:#243044; --text:#e8eefc; --muted:#8aa0c2;
  --accent:#2dd4bf; --accent2:#38bdf8; --head:#152033;
}}
* {{ box-sizing:border-box; }}
* {{ scrollbar-width:thin; scrollbar-color:rgba(45,212,191,.5) rgba(17,26,43,.7); }}
*::-webkit-scrollbar {{ width:10px; height:10px; }}
*::-webkit-scrollbar-track {{ background:rgba(17,26,43,.8); border-radius:999px; }}
*::-webkit-scrollbar-thumb {{
  background:linear-gradient(180deg,rgba(45,212,191,.55),rgba(56,189,248,.45));
  border-radius:999px; border:2px solid rgba(11,18,32,.9);
}}
body {{
  margin:0; padding:1.75rem 2rem 2.5rem;
  font-family:"Segoe UI",system-ui,sans-serif;
  background:radial-gradient(900px 420px at 8% -8%,rgba(45,212,191,.12),transparent 55%),
             radial-gradient(700px 360px at 92% 0%,rgba(56,189,248,.1),transparent 50%),
             var(--bg);
  color:var(--text); line-height:1.45;
}}
.wrap {{ max-width:1100px; margin:0 auto; }}
header {{
  display:flex; flex-wrap:wrap; justify-content:space-between; gap:1rem;
  padding:1.1rem 1.25rem; border:1px solid var(--line); border-radius:14px;
  background:linear-gradient(180deg,rgba(17,26,43,.95),rgba(11,18,32,.9));
  margin-bottom:1.25rem;
}}
h1 {{ margin:0; font-size:1.55rem; color:var(--accent2); letter-spacing:.01em; }}
.meta {{ color:var(--muted); font-size:.88rem; margin:.35rem 0 0; }}
.scorebox {{
  text-align:right; min-width:140px;
}}
.score {{
  font-size:2.4rem; font-weight:700; color:var(--accent); line-height:1;
}}
.grade {{
  display:inline-block; margin-top:.35rem; padding:.2rem .55rem; border-radius:999px;
  background:rgba(45,212,191,.15); color:var(--accent); font-size:.8rem; font-weight:600;
}}
section {{
  margin:1.1rem 0; padding:1rem 1.15rem 1.2rem; border:1px solid var(--line);
  border-radius:14px; background:rgba(17,26,43,.72);
}}
h2 {{
  margin:0 0 .75rem; font-size:.95rem; text-transform:uppercase; letter-spacing:.12em;
  color:var(--muted); font-weight:600;
}}
.table-wrap {{ overflow:auto; max-height:420px; border-radius:10px; border:1px solid var(--line); }}
table {{ border-collapse:separate; border-spacing:0; width:100%; font-size:.9rem; }}
th, td {{ padding:.55rem .7rem; text-align:left; vertical-align:top; border-bottom:1px solid var(--line); }}
th {{
  position:sticky; top:0; z-index:1;
  background:var(--head); color:var(--muted); font-size:.72rem;
  text-transform:uppercase; letter-spacing:.08em; font-weight:600;
}}
tbody tr:nth-child(even) {{ background:rgba(255,255,255,.02); }}
tbody tr:hover {{ background:rgba(56,189,248,.06); }}
td.num {{ text-align:right; font-variant-numeric:tabular-nums; white-space:nowrap; }}
td.mono {{ font-family:Consolas,"Courier New",monospace; font-size:.82rem; color:#c5d4ef; }}
td.empty {{ color:var(--muted); text-align:center; padding:1.2rem; }}
.badge {{
  display:inline-block; padding:.15rem .45rem; border-radius:6px;
  background:rgba(56,189,248,.14); color:#7dd3fc; font-size:.75rem; font-weight:600;
}}
@media print {{
  body {{ background:#fff; color:#111; }}
  header, section {{ background:#fff; border-color:#ddd; }}
  h1 {{ color:#0b1220; }} .score,.grade {{ color:#0b1220; }}
  th {{ background:#f0f2f5; color:#333; }}
  .table-wrap {{ max-height:none; overflow:visible; }}
}}
</style></head><body><div class="wrap">
<header>
  <div>
    <h1>{title}</h1>
    <p class="meta">Generated {ts}<br/>Session {sid} · Alerts {alerts}</p>
  </div>
  <div class="scorebox">
    <div class="score">{score:.1}</div>
    <div class="grade">{grade}</div>
  </div>
</header>

<section>
  <h2>Readiness summary</h2>
  <div class="table-wrap">
  <table>
    <thead><tr><th>Metric</th><th>Value</th></tr></thead>
    <tbody>
      <tr><td>Score</td><td class="num">{score:.2}</td></tr>
      <tr><td>Grade</td><td class="num">{grade}</td></tr>
      <tr><td>PQC %</td><td class="num">{pqc:.1}%</td></tr>
      <tr><td>Hybrid %</td><td class="num">{hyb:.1}%</td></tr>
      <tr><td>Classical %</td><td class="num">{cls:.1}%</td></tr>
      <tr><td>Unencrypted %</td><td class="num">{une:.1}%</td></tr>
      <tr><td>Unknown %</td><td class="num">{unk:.1}%</td></tr>
      <tr><td>Alert count</td><td class="num">{alerts}</td></tr>
    </tbody>
  </table>
  </div>
</section>

<section>
  <h2>Recommendations</h2>
  <div class="table-wrap">
  <table>
    <thead><tr><th>#</th><th>Recommendation</th></tr></thead>
    <tbody>
{rec_rows}
    </tbody>
  </table>
  </div>
</section>

<section>
  <h2>Services</h2>
  <div class="table-wrap">
  <table>
    <thead>
      <tr><th>Name</th><th>Class</th><th>Flows</th><th>Endpoints</th><th>Risk</th><th>Algorithms</th></tr>
    </thead>
    <tbody>
{service_rows}
    </tbody>
  </table>
  </div>
</section>

<section>
  <h2>CBOM</h2>
  <div class="table-wrap">
  <table>
    <thead>
      <tr><th>Component</th><th>Algorithm</th><th>Family</th><th>QS</th><th>Hybrid</th><th>Count</th><th>Risk</th></tr>
    </thead>
    <tbody>
{cbom_rows}
    </tbody>
  </table>
  </div>
</section>
</div></body></html>"#,
            title = html_escape(&self.title),
            ts = html_escape(&self.generated_at),
            sid = html_escape(&self.session_id),
            alerts = self.alert_count,
            score = self.readiness.score,
            grade = html_escape(&self.readiness.grade),
            pqc = self.readiness.pqc_pct,
            hyb = self.readiness.hybrid_pct,
            cls = self.readiness.classical_pct,
            une = self.readiness.unencrypted_pct,
            unk = self.readiness.unknown_pct,
            rec_rows = rec_rows,
            service_rows = service_rows,
            cbom_rows = cbom_rows,
        )
    }

    /// PDF with table-style sections (Courier-aligned columns).
    pub fn to_pdf(&self) -> Vec<u8> {
        let mut lines: Vec<String> = Vec::new();
        lines.push(self.title.clone());
        lines.push(format!(
            "Generated: {}   Session: {}   Alerts: {}",
            self.generated_at, self.session_id, self.alert_count
        ));
        lines.push(String::new());

        lines.push("READINESS SUMMARY".into());
        lines.push(table_rule(&[18, 14]));
        lines.push(format!("{}  {}", pad("Metric", 18), pad("Value", 14)));
        lines.push(table_rule(&[18, 14]));
        lines.push(format!(
            "{}  {}",
            pad("Score", 18),
            pad(&format!("{:.2}", self.readiness.score), 14)
        ));
        lines.push(format!(
            "{}  {}",
            pad("Grade", 18),
            pad(&self.readiness.grade, 14)
        ));
        lines.push(format!(
            "{}  {}",
            pad("PQC %", 18),
            pad(&format!("{:.1}%", self.readiness.pqc_pct), 14)
        ));
        lines.push(format!(
            "{}  {}",
            pad("Hybrid %", 18),
            pad(&format!("{:.1}%", self.readiness.hybrid_pct), 14)
        ));
        lines.push(format!(
            "{}  {}",
            pad("Classical %", 18),
            pad(&format!("{:.1}%", self.readiness.classical_pct), 14)
        ));
        lines.push(format!(
            "{}  {}",
            pad("Unencrypted %", 18),
            pad(&format!("{:.1}%", self.readiness.unencrypted_pct), 14)
        ));
        lines.push(format!(
            "{}  {}",
            pad("Unknown %", 18),
            pad(&format!("{:.1}%", self.readiness.unknown_pct), 14)
        ));
        lines.push(format!(
            "{}  {}",
            pad("Alerts", 18),
            pad(&self.alert_count.to_string(), 14)
        ));
        lines.push(table_rule(&[18, 14]));
        lines.push(String::new());

        lines.push("RECOMMENDATIONS".into());
        lines.push(table_rule(&[4, 92]));
        lines.push(format!("{}  {}", pad("#", 4), pad("Recommendation", 92)));
        lines.push(table_rule(&[4, 92]));
        if self.readiness.recommendations.is_empty() {
            lines.push(format!("{}  {}", pad("-", 4), pad("(none)", 92)));
        } else {
            for (i, r) in self.readiness.recommendations.iter().enumerate() {
                lines.push(format!(
                    "{}  {}",
                    pad(&(i + 1).to_string(), 4),
                    pad(r, 92)
                ));
            }
        }
        lines.push(table_rule(&[4, 92]));
        lines.push(String::new());

        lines.push("SERVICES".into());
        let svc_w = [22, 12, 7, 9, 7, 36];
        lines.push(table_rule(&svc_w));
        lines.push(format!(
            "{}  {}  {}  {}  {}  {}",
            pad("Name", svc_w[0]),
            pad("Class", svc_w[1]),
            pad("Flows", svc_w[2]),
            pad("Endpoints", svc_w[3]),
            pad("Risk", svc_w[4]),
            pad("Algorithms", svc_w[5]),
        ));
        lines.push(table_rule(&svc_w));
        if self.services.is_empty() {
            lines.push(pad("(no services)", 96));
        } else {
            for s in &self.services {
                lines.push(format!(
                    "{}  {}  {}  {}  {}  {}",
                    pad(&s.name, svc_w[0]),
                    pad(s.dominant_class.as_str(), svc_w[1]),
                    pad(&s.flow_count.to_string(), svc_w[2]),
                    pad(&s.endpoints.to_string(), svc_w[3]),
                    pad(&format!("{:.2}", s.avg_risk), svc_w[4]),
                    pad(&s.algorithms.join(", "), svc_w[5]),
                ));
            }
        }
        lines.push(table_rule(&svc_w));
        lines.push(String::new());

        lines.push("CBOM".into());
        let cbom_w = [18, 22, 14, 5, 7, 6, 7];
        lines.push(table_rule(&cbom_w));
        lines.push(format!(
            "{}  {}  {}  {}  {}  {}  {}",
            pad("Component", cbom_w[0]),
            pad("Algorithm", cbom_w[1]),
            pad("Family", cbom_w[2]),
            pad("QS", cbom_w[3]),
            pad("Hybrid", cbom_w[4]),
            pad("Count", cbom_w[5]),
            pad("Risk", cbom_w[6]),
        ));
        lines.push(table_rule(&cbom_w));
        if self.cbom.is_empty() {
            lines.push(pad("(no cbom entries)", 96));
        } else {
            for e in &self.cbom {
                lines.push(format!(
                    "{}  {}  {}  {}  {}  {}  {}",
                    pad(&e.component, cbom_w[0]),
                    pad(&e.algorithm, cbom_w[1]),
                    pad(&e.family, cbom_w[2]),
                    pad(&e.quantum_safe.to_string(), cbom_w[3]),
                    pad(&e.hybrid.to_string(), cbom_w[4]),
                    pad(&e.occurrences.to_string(), cbom_w[5]),
                    pad(&format!("{:.2}", e.risk), cbom_w[6]),
                ));
            }
        }
        lines.push(table_rule(&cbom_w));

        build_simple_pdf(&lines)
    }
}

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn pad(s: &str, width: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() > width {
        let keep = width.saturating_sub(3).max(1);
        let mut t: String = chars.into_iter().take(keep).collect();
        t.push_str("...");
        while t.chars().count() < width {
            t.push(' ');
        }
        t
    } else {
        let mut t = s.to_string();
        while t.chars().count() < width {
            t.push(' ');
        }
        t
    }
}

fn table_rule(widths: &[usize]) -> String {
    let parts: Vec<String> = widths.iter().map(|w| "-".repeat(*w)).collect();
    parts.join("--")
}

fn pdf_escape(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            '\r' | '\n' => out.push(' '),
            '…' => out.push_str("..."),
            c if (c as u32) < 128 => out.push(c),
            c => {
                let n = c as u32;
                if (128..=255).contains(&n) {
                    out.push_str(&format!("\\{n:03o}"));
                } else {
                    out.push('?');
                }
            }
        }
    }
    out
}

fn build_simple_pdf(lines: &[String]) -> Vec<u8> {
    // Courier ~6.0pt width per char at 8.5pt → ~95 chars fit on A4 with margins.
    const LINES_PER_PAGE: usize = 52;
    let pages: Vec<&[String]> = if lines.is_empty() {
        vec![&[][..]]
    } else {
        lines.chunks(LINES_PER_PAGE).collect()
    };
    let page_count = pages.len().max(1);

    let mut objects: Vec<Vec<u8>> = Vec::new();
    objects.push(b"".to_vec());

    let kids: String = (0..page_count)
        .map(|i| format!("{} 0 R", 4 + 2 * i))
        .collect::<Vec<_>>()
        .join(" ");

    objects.push(b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());
    objects.push(format!("<< /Type /Pages /Kids [{kids}] /Count {page_count} >>").into_bytes());
    // Courier keeps table columns aligned.
    objects.push(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>".to_vec());

    for (page_idx, page_lines) in pages.iter().enumerate() {
        let content_id = 5 + 2 * page_idx;
        objects.push(
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] \
                 /Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>"
            )
            .into_bytes(),
        );

        let mut stream = String::from("BT\n/F1 8.5 Tf\n12 TL\n36 800 Td\n");
        for (i, line) in page_lines.iter().enumerate() {
            let truncated: String = line.chars().take(98).collect();
            let esc = pdf_escape(&truncated);
            if i == 0 {
                stream.push_str(&format!("({esc}) Tj\n"));
            } else {
                stream.push_str(&format!("T*\n({esc}) Tj\n"));
            }
        }
        stream.push_str("ET\n");
        let stream_bytes = stream.into_bytes();
        let mut content = format!("<< /Length {} >>\nstream\n", stream_bytes.len()).into_bytes();
        content.extend_from_slice(&stream_bytes);
        content.extend_from_slice(b"endstream");
        objects.push(content);
    }

    let mut out: Vec<u8> = b"%PDF-1.4\n".to_vec();
    let mut offsets: Vec<usize> = vec![0];
    for (i, obj) in objects.iter().enumerate().skip(1) {
        offsets.push(out.len());
        out.extend_from_slice(format!("{i} 0 obj\n").as_bytes());
        out.extend_from_slice(obj);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref_pos = out.len();
    let n = objects.len();
    out.extend_from_slice(format!("xref\n0 {n}\n").as_bytes());
    out.extend_from_slice(b"0000000000 65535 f \n");
    for off in offsets.iter().skip(1) {
        out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!("trailer\n<< /Size {n} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n").as_bytes(),
    );
    out
}
