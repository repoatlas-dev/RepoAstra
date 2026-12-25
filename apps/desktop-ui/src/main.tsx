import { Component, StrictMode, type ErrorInfo, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import "./index.css";
import App from "./App";
import { I18nProvider, getCurrentLocale } from "./i18n";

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
      const zh = getCurrentLocale() === "zh-CN";
      return (
        <div
          style={{
            padding: 32,
            maxWidth: 640,
            margin: "48px auto",
            backgroundColor: "var(--surface)",
            border: "1px solid var(--hairline-strong)",
            borderRadius: 0,
            color: "var(--ink)",
          }}
        >
          <h1 style={{ fontSize: 16, fontWeight: 600 }}>
            {zh
              ? "RepoAstra 界面遇到未捕获错误"
              : "RepoAstra encountered a UI error"}
          </h1>
          <pre
            style={{
              marginTop: 12,
              padding: 12,
              borderRadius: 0,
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
              borderRadius: 0,
              backgroundColor: "var(--cta-bg)",
              color: "var(--cta-ink)",
              fontWeight: 500,
              cursor: "pointer",
            }}
          >
            {zh ? "重新加载 RepoAstra" : "Reload RepoAstra"}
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
      <I18nProvider>
        <App />
      </I18nProvider>
    </RootErrorBoundary>
  </StrictMode>,
);
