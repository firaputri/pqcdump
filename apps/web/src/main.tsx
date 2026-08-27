import { Component, StrictMode, type ErrorInfo, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import "./index.css";
import App from "./App";

class RootErrorBoundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error(error, info.componentStack);
  }

  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div
        style={{
          minHeight: "100%",
          padding: 32,
          color: "#e8eefc",
          fontFamily: "Segoe UI, sans-serif",
        }}
      >
        <h1 style={{ fontSize: 22, margin: "0 0 12px" }}>PQC Dump</h1>
        <p style={{ color: "#a8b7d4", margin: "0 0 16px" }}>
          The dashboard hit a render error. Reload to continue.
        </p>
        <pre
          style={{
            whiteSpace: "pre-wrap",
            background: "#111a2b",
            padding: 12,
            borderRadius: 8,
            color: "#f59e0b",
          }}
        >
          {this.state.error.message}
        </pre>
        <button
          type="button"
          onClick={() => window.location.reload()}
          style={{
            marginTop: 16,
            background: "#2dd4bf",
            border: 0,
            borderRadius: 8,
            padding: "8px 14px",
            fontWeight: 600,
            cursor: "pointer",
          }}
        >
          Reload
        </button>
      </div>
    );
  }
}

const rootEl = document.getElementById("root")!;
const g = globalThis as typeof globalThis & {
  __pqcDumpRoot?: ReturnType<typeof createRoot>;
};
const root = g.__pqcDumpRoot ?? (g.__pqcDumpRoot = createRoot(rootEl));
root.render(
  <StrictMode>
    <RootErrorBoundary>
      <App />
    </RootErrorBoundary>
  </StrictMode>,
);
