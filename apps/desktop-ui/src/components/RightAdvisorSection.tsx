import { useEffect, useRef, useState } from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { MessageCircleQuestion, Send, Square } from "lucide-react";
import { useI18n } from "../i18n";
import type { UiChatTurn } from "./ChatPane";

interface RightAdvisorSectionProps {
  open: boolean;
  onToggle: () => void;
  label: string | null;
  placeholder?: string;
  turns: UiChatTurn[];
  busy: boolean;
  onSend: (question: string) => void;
  onStop: () => void;
}

export function RightAdvisorSection({
  open,
  onToggle,
  label,
  placeholder,
  turns,
  busy,
  onSend,
  onStop,
}: RightAdvisorSectionProps) {
  const { t } = useI18n();
  const [question, setQuestion] = useState("");
  const scrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const el = scrollRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [turns, busy]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (busy) return;
    const trimmed = question.trim();
    if (!trimmed) return;
    setQuestion("");
    onSend(trimmed);
  };

  return (
    <div
      className="flex shrink-0 flex-col"
      style={{
        borderTop: "1px solid var(--hairline)",
        backgroundColor: "var(--surface)",
      }}
    >
      <button
        type="button"
        aria-expanded={open}
        onClick={onToggle}
        className="flex h-9 w-full items-center justify-between px-4 text-[12px] font-medium transition-colors hover:bg-[var(--hover)]"
        style={{ color: "var(--ink)" }}
      >
        <span className="flex min-w-0 items-center gap-1.5">
          <MessageCircleQuestion
            className="h-3.5 w-3.5 shrink-0"
            style={{ color: "var(--accent-text)" }}
            aria-hidden="true"
          />
          <span className="truncate-cell">
            {label
              ? t("advisor.titleWithLabel", { label })
              : t("advisor.titleDefault")}
          </span>
        </span>
        <span className="text-[11px]" style={{ color: "var(--muted)" }}>
          {open ? t("common.collapse") : t("common.expand")}
        </span>
      </button>

      {open ? (
        <div
          className="flex flex-col"
          style={{
            borderTop: "1px solid var(--hairline)",
            maxHeight: "260px",
          }}
        >
          <div
            ref={scrollRef}
            className="atlas-scroll flex-1 space-y-2.5 overflow-y-auto px-4 py-2.5 text-[12px]"
          >
            {turns.length === 0 ? (
              <div style={{ color: "var(--muted)" }}>
                {t("advisor.emptyHint")}
              </div>
            ) : (
              turns.map((turn) => (
                <div
                  key={turn.id}
                  className={turn.role === "user" ? "pl-4 text-right" : ""}
                >
                  {turn.role === "user" ? (
                    <div
                      className="inline-block px-2.5 py-1.5 text-left text-[12px]"
                      style={{
                        backgroundColor: "var(--selected)",
                        color: "var(--ink)",
                      }}
                    >
                      {turn.content}
                    </div>
                  ) : turn.error ? (
                    <div
                      className="px-2.5 py-1.5 text-[11.5px]"
                      style={{
                        backgroundColor: "var(--danger-bg)",
                        color: "var(--danger-text)",
                      }}
                    >
                      {turn.error}
                    </div>
                  ) : (
                    <div className="atlas-md text-[12px]">
                      {turn.content ? (
                        <ReactMarkdown remarkPlugins={[remarkGfm]}>
                          {turn.content}
                        </ReactMarkdown>
                      ) : turn.streaming ? (
                        <span style={{ color: "var(--muted)" }}>
                          {t("advisor.analyzing")}
                        </span>
                      ) : null}
                    </div>
                  )}
                </div>
              ))
            )}
          </div>

          <form
            onSubmit={handleSubmit}
            className="flex items-center gap-1.5 px-3 py-2"
            style={{ borderTop: "1px solid var(--hairline)" }}
          >
            <input
              type="text"
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
              onKeyDown={(e) => {
                if (
                  e.key === "Enter" &&
                  !e.nativeEvent.isComposing &&
                  e.keyCode !== 229
                ) {
                  handleSubmit(e);
                }
              }}
              placeholder={placeholder ?? t("advisor.placeholder")}
              className="h-7 flex-1 px-2 text-[12px]"
              style={{
                backgroundColor: "var(--bg)",
                border: "1px solid var(--hairline)",
                color: "var(--ink)",
              }}
            />
            {busy ? (
              <button
                type="button"
                onClick={onStop}
                aria-label={t("advisor.stopAria")}
                className="flex h-7 w-7 shrink-0 items-center justify-center hover:bg-[var(--hover)]"
                style={{ color: "var(--danger-text)" }}
              >
                <Square className="h-3 w-3 fill-current" aria-hidden="true" />
              </button>
            ) : (
              <button
                type="submit"
                disabled={!question.trim()}
                aria-label={t("advisor.sendAria")}
                className="atlas-btn-primary flex h-7 w-7 shrink-0 items-center justify-center"
              >
                <Send className="h-3 w-3" aria-hidden="true" />
              </button>
            )}
          </form>
        </div>
      ) : null}
    </div>
  );
}
