import { Component, StrictMode, type ErrorInfo, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import "./index.css";
import App from "./App";

class RootErrorBoundary extends Component<
  { children: ReactNode },
  { error: Error | null }
> {
  state: { error: Error | null } = { error: null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error("RepoAstra UI uncaught error:", error, info.componentStack);
  }

  render() {
    if (this.state.error) {
      return (
        <div
          style={{
            padding: 32,
            maxWidth: 640,
            margin: "48px auto",
            backgroundColor: "var(--surface)",
            border: "1px solid var(--hairline-strong)",
            borderRadius: 10,
            color: "var(--ink)",
          }}
        >
          <h1 style={{ fontSize: 16, fontWeight: 600 }}>
            RepoAstra encountered a UI error
          </h1>
          <pre
            style={{
              marginTop: 12,
              padding: 12,
              borderRadius: 6,
              backgroundColor: "var(--bg)",
              fontSize: 12,
              whiteSpace: "pre-wrap",
              wordBreak: "break-word",
            }}
          >
            {this.state.error.message}
          </pre>
          <button
            type="button"
            onClick={() => window.location.reload()}
            style={{
              marginTop: 16,
              padding: "6px 14px",
              borderRadius: 6,
              backgroundColor: "var(--accent)",
              color: "var(--accent-ink)",
              fontWeight: 500,
              cursor: "pointer",
            }}
          >
            Reload RepoAstra
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <RootErrorBoundary>
      <App />
    </RootErrorBoundary>
  </StrictMode>,
);
