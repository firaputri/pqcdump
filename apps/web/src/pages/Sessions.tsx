import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { client } from "@/lib/api";
import { useSessionScope } from "@/lib/session";
import { formatLocalDateTime, shortId, errText } from "@/lib/utils";
import { PageHeader, Panel } from "@/components/ui";

export function SessionsPage() {
  const navigate = useNavigate();
  const { sessions, sessionId, setSessionId, refreshSessions } = useSessionScope();
  const [error, setError] = useState<string | null>(null);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [draftName, setDraftName] = useState("");
  const [renaming, setRenaming] = useState(false);

  useEffect(() => {
    void refreshSessions();
  }, [refreshSessions]);

  const openSessionDetail = (id: string) => {
    if (editingId === id) return;
    setSessionId(id);
    navigate(`/sessions/detail/${id}`);
  };

  const beginRename = (id: string, name: string) => {
    setEditingId(id);
    setDraftName(name);
    setError(null);
  };

  const cancelRename = () => {
    setEditingId(null);
    setDraftName("");
  };

  const saveRename = async (id: string) => {
    const name = draftName.trim();
    if (!name) {
      setError("Session name cannot be empty");
      return;
    }
    setRenaming(true);
    setError(null);
    try {
      await client.renameSession(id, name);
      await refreshSessions();
      cancelRename();
    } catch (e) {
      setError(errText(e));
    } finally {
      setRenaming(false);
    }
  };

  return (
    <div>
      <PageHeader title="Sessions" />

      {error ? (
        <Panel className="mb-4 border-danger/40 p-3 text-sm text-danger">{error}</Panel>
      ) : null}

      <Panel className="mb-6 overflow-hidden">
        <div className="border-b border-ink-600 px-4 py-3 text-sm font-medium">Capture sessions</div>
        <table className="w-full text-left text-sm">
          <thead className="text-[11px] uppercase tracking-wider text-mist-500">
            <tr>
              <th className="px-4 py-2">Name</th>
              <th className="px-2 py-2">Started</th>
              <th className="px-2 py-2">Status</th>
              <th className="px-2 py-2">Flows</th>
              <th className="px-2 py-2">Packets</th>
              <th className="px-4 py-2">Readiness</th>
            </tr>
          </thead>
          <tbody>
            {sessions.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-mist-500">
                  No sessions yet.
                </td>
              </tr>
            ) : (
              sessions.map((s) => (
                <tr
                  key={s.id}
                  role="link"
                  tabIndex={0}
                  aria-label={`Open session ${s.name}`}
                  className={`cursor-pointer border-t border-ink-700 transition-colors hover:bg-ink-800/50 ${
                    sessionId === s.id ? "bg-ink-800/70" : ""
                  }`}
                  onClick={() => openSessionDetail(s.id)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      openSessionDetail(s.id);
                    }
                  }}
                >
                  <td
                    className="px-4 py-2.5"
                    onClick={editingId === s.id ? (e) => e.stopPropagation() : undefined}
                  >
                    {editingId === s.id ? (
                      <div className="flex flex-wrap items-center gap-2">
                        <input
                          className="min-w-[12rem] flex-1 rounded border border-ink-500 bg-ink-900 px-2 py-1 text-sm"
                          value={draftName}
                          autoFocus
                          disabled={renaming}
                          onChange={(e) => setDraftName(e.target.value)}
                          onKeyDown={(e) => {
                            if (e.key === "Enter") void saveRename(s.id);
                            if (e.key === "Escape") cancelRename();
                          }}
                        />
                        <button
                          type="button"
                          className="rounded bg-signal/20 px-2 py-1 text-xs text-signal hover:bg-signal/30 disabled:opacity-50"
                          disabled={renaming}
                          onClick={() => void saveRename(s.id)}
                        >
                          Save
                        </button>
                        <button
                          type="button"
                          className="rounded px-2 py-1 text-xs text-mist-400 hover:text-mist-200"
                          disabled={renaming}
                          onClick={cancelRename}
                        >
                          Cancel
                        </button>
                      </div>
                    ) : (
                      <div className="group flex items-start gap-2">
                        <div className="min-w-0 flex-1">
                          <div className="font-medium">{s.name}</div>
                          <div className="font-mono text-[11px] text-mist-500">{shortId(s.id)}</div>
                        </div>
                        <button
                          type="button"
                          className="shrink-0 rounded px-1.5 py-0.5 text-[11px] text-mist-500 opacity-0 hover:bg-ink-700 hover:text-mist-200 group-hover:opacity-100"
                          onClick={(e) => {
                            e.stopPropagation();
                            beginRename(s.id, s.name);
                          }}
                        >
                          Rename
                        </button>
                      </div>
                    )}
                  </td>
                  <td className="whitespace-nowrap px-2 py-2.5 text-mist-300">
                    {formatLocalDateTime(s.started_at)}
                  </td>
                  <td className="px-2 py-2.5 capitalize">{s.status}</td>
                  <td className="px-2 py-2.5">{s.flow_count}</td>
                  <td className="px-2 py-2.5">{s.packet_count}</td>
                  <td className="px-4 py-2.5 text-signal">
                    {s.quantum_readiness != null ? s.quantum_readiness.toFixed(1) : "—"}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </Panel>
    </div>
  );
}
