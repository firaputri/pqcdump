import { useState } from "react";
import { Download } from "lucide-react";
import { client } from "@/lib/api";
import { useSessionScope } from "@/lib/session";
import { downloadBytes, errText } from "@/lib/utils";
import { PageHeader, Panel } from "@/components/ui";

const formats = ["json", "csv", "html", "pdf"] as const;

export function ReportsPage() {
  const { sessionId } = useSessionScope();
  const [format, setFormat] = useState<(typeof formats)[number]>("json");
  const [preview, setPreview] = useState("");
  const [previewHtml, setPreviewHtml] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function generate() {
    if (!sessionId) {
      setError("Select a session first.");
      return;
    }
    setBusy(true);
    setError(null);
    setPreviewHtml(null);
    try {
      const { text, bytes, contentType, filename, format: fmt } = await client.report(
        format,
        sessionId,
      );

      if (fmt === "pdf" && bytes) {
        downloadBytes(bytes, filename, "application/pdf");
        setPreviewHtml(null);
        setPreview(`PDF downloaded: ${filename} (${bytes.byteLength} bytes)`);
      } else if (fmt === "html") {
        setPreviewHtml(text);
        setPreview("");
        downloadBytes(text, filename, "text/html;charset=utf-8");
      } else if (fmt === "json") {
        try {
          setPreview(JSON.stringify(JSON.parse(text), null, 2));
        } catch {
          setPreview(text);
        }
        setPreviewHtml(null);
        downloadBytes(text, filename, "application/json;charset=utf-8");
      } else {
        setPreview(text);
        setPreviewHtml(null);
        const mime = contentType.includes("csv") ? "text/csv;charset=utf-8" : contentType;
        downloadBytes(text, filename, mime);
      }
    } catch (e) {
      setError(errText(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      <PageHeader title="Reports" />
      <Panel className="mb-6 p-5">
        <div className="flex flex-wrap items-end gap-4">
          <label className="text-sm">
            <span className="mb-1.5 block text-mist-500">Format</span>
            <select
              value={format}
              onChange={(e) => setFormat(e.target.value as (typeof formats)[number])}
              className="rounded-lg border border-ink-600 bg-ink-900 px-3 py-2"
            >
              <option value="json">JSON</option>
              <option value="csv">CSV</option>
              <option value="html">HTML</option>
              <option value="pdf">PDF</option>
            </select>
          </label>
          <button
            type="button"
            disabled={busy || !sessionId}
            onClick={() => void generate()}
            className="inline-flex items-center gap-2 rounded-lg bg-signal px-4 py-2 text-sm font-semibold text-ink-950 disabled:opacity-50"
          >
            <Download className="size-4" />
            {busy ? "Generating…" : "Generate & download"}
          </button>
        </div>
        {error ? <p className="mt-3 text-sm text-danger">{error}</p> : null}
      </Panel>
      <Panel className="overflow-hidden">
        <div className="border-b border-ink-600 px-4 py-3 text-sm font-medium">Preview</div>
        {previewHtml ? (
          <iframe
            title="Report preview"
            className="h-[520px] w-full bg-ink-950"
            srcDoc={previewHtml}
          />
        ) : (
          <pre className="max-h-[520px] overflow-auto p-4 font-mono text-[11px] text-mist-300 whitespace-pre-wrap">
            {preview || "Generate a report to preview."}
          </pre>
        )}
      </Panel>
    </div>
  );
}
