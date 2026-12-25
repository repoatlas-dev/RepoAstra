import { forwardRef, useEffect, useMemo, useState } from "react";
import {
  CheckSquare,
  ExternalLink,
  FolderOpen,
  Loader2,
  MessageCircleQuestion,
  Package,
  RefreshCw,
  Search,
  SendHorizontal,
  Sparkles,
  Square,
  Trash2,
  X,
} from "lucide-react";
import type {
  AiAppPick,
  AppLeftoverItem,
  InstalledAppInfo,
} from "../types/atlas";
import { formatBytes } from "../utils/format";
import type { UiChatTurn } from "./ChatPane";
import { WindowControls } from "./WindowControls";

function stripAppPicksFence(text: string): string {
  return text
    .replace(/```atlas-app-picks[\s\S]*?(?:```|$)/g, "")
    .trim();
}

interface AppsCenterPaneProps {
  apps: InstalledAppInfo[];
  loading: boolean;
  selectedApp: InstalledAppInfo | null;
  checkedAppIds: Set<string>;
  aiPicksById: Record<string, AiAppPick>;
  onSelectApp: (app: InstalledAppInfo) => void;
  onToggleCheckApp: (appId: string) => void;
  onClearCheckedApps: () => void;
  onRefresh: () => void;
  onAskAiApp: (app: InstalledAppInfo) => void;
}

export function AppsCenterPane({
  apps,
  loading,
  selectedApp,
  checkedAppIds,
  aiPicksById,
  onSelectApp,
  onToggleCheckApp,
  onClearCheckedApps,
  onRefresh,
  onAskAiApp,
}: AppsCenterPaneProps) {
  const [query, setQuery] = useState("");
  const [filterMode, setFilterMode] = useState<"all" | "checked" | "ai">("all");

  const aiPickCount = useMemo(
    () => apps.filter((a) => Boolean(aiPicksById[a.id])).length,
    [apps, aiPicksById],
  );
  const checkedCount = useMemo(
    () => apps.filter((a) => checkedAppIds.has(a.id)).length,
    [apps, checkedAppIds],
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return apps.filter((a) => {
      if (filterMode === "checked" && !checkedAppIds.has(a.id)) return false;
      if (filterMode === "ai" && !aiPicksById[a.id]) return false;
      if (!q) return true;
      return (
        a.name.toLowerCase().includes(q) ||
        a.publisher.toLowerCase().includes(q)
      );
    });
  }, [apps, query, filterMode, checkedAppIds, aiPicksById]);

  return (
    <section
      aria-label="已安装应用卸载列表"
      className="atlas-pane flex min-w-0 flex-1 flex-col overflow-hidden"
      style={{ backgroundColor: "var(--surface)" }}
    >
      <header
        data-tauri-drag-region
        className="scan-line-host flex h-12 shrink-0 items-center justify-between gap-3 px-4 select-none"
        data-scanning={loading ? "true" : "false"}
        style={{ borderBottom: "1px solid var(--hairline)" }}
      >
        <div data-tauri-drag-region className="flex items-baseline gap-2.5">
          <h1
            data-tauri-drag-region
            className="text-[14px] font-semibold tracking-tight"
          >
            应用卸载
          </h1>
          <span
            data-tauri-drag-region
            className="text-[11.5px] tabular-nums"
            style={{ color: "var(--muted)" }}
          >
            共 {apps.length} 款已安装程序
            {checkedCount > 0 ? ` · 已勾选 ${checkedCount} 款` : ""}
          </span>
        </div>

        <div data-tauri-drag-region className="flex-1 self-stretch" />

        <button
          type="button"
          disabled={loading}
          onClick={onRefresh}
          className="flex h-7 items-center gap-1.5 px-2.5 text-[12px] hover:bg-[var(--hover)] disabled:opacity-45"
          style={{
            border: "1px solid var(--hairline-strong)",
            color: "var(--ink)",
          }}
        >
          <RefreshCw
            className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`}
            aria-hidden="true"
          />
          <span>刷新列表</span>
        </button>
      </header>

      {/* Search + Filter Strip */}
      <div
        className="flex shrink-0 flex-wrap items-center justify-between gap-2 px-4 py-2"
        style={{
          backgroundColor: "var(--bg)",
          borderBottom: "1px solid var(--hairline)",
        }}
      >
        <div className="relative flex min-w-[180px] flex-1 items-center">
          <Search
            className="pointer-events-none absolute left-2.5 h-3.5 w-3.5"
            style={{ color: "var(--muted)" }}
            aria-hidden="true"
          />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="搜索已安装软件或发布者…"
            className="h-7 w-full pr-7 pl-8 text-[12px]"
            style={{
              backgroundColor: "var(--surface)",
              border: "1px solid var(--hairline)",
              color: "var(--ink)",
            }}
          />
          {query ? (
            <button
              type="button"
              onClick={() => setQuery("")}
              aria-label="清空搜索"
              className="absolute right-1 flex h-5 w-5 items-center justify-center hover:bg-[var(--hover)]"
              style={{ color: "var(--muted)" }}
            >
              <X className="h-3 w-3" aria-hidden="true" />
            </button>
          ) : null}
        </div>

        <div className="flex shrink-0 items-center gap-1 text-[11.5px]">
          {(
            [
              { id: "all", label: `全部 ${apps.length}` },
              { id: "checked", label: `已勾选 ${checkedCount}` },
              { id: "ai", label: `AI 建议 ${aiPickCount}` },
            ] as const
          ).map((f) => {
            const active = filterMode === f.id;
            return (
              <button
                key={f.id}
                type="button"
                aria-pressed={active}
                onClick={() => setFilterMode(f.id)}
                className="h-7 px-2 tabular-nums transition-colors hover:bg-[var(--hover)]"
                style={{
                  backgroundColor: active ? "var(--selected)" : "var(--surface)",
                  border: active
                    ? "1px solid var(--accent)"
                    : "1px solid var(--hairline)",
                  color: active ? "var(--ink)" : "var(--muted)",
                  fontWeight: active ? 500 : 400,
                }}
              >
                {f.label}
              </button>
            );
          })}

          {checkedCount > 0 ? (
            <button
              type="button"
              onClick={onClearCheckedApps}
              className="h-7 px-2 text-[11.5px] hover:underline"
              style={{ color: "var(--muted)" }}
            >
              清空勾选
            </button>
          ) : null}
        </div>
      </div>

      <div className="atlas-scroll flex-1 overflow-y-auto px-4 py-2">
        {loading && apps.length === 0 ? (
          <div
            className="flex h-48 items-center justify-center gap-2 text-[12.5px]"
            style={{ color: "var(--muted)" }}
          >
            <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
            <span>正在读取 Windows 注册表软件清单…</span>
          </div>
        ) : filtered.length === 0 ? (
          <div
            className="py-10 text-center text-[12.5px]"
            style={{ color: "var(--muted)" }}
          >
            {filterMode === "ai"
              ? "尚未触发 AI 推荐；在右侧边栏点击「让 AI 筛选并勾选」即可自动标出候选软件。"
              : filterMode === "checked"
                ? "当前没有已勾选软件。"
                : "没有匹配的应用程序"}
          </div>
        ) : (
          <div className="mx-auto max-w-[820px]">
            {filtered.map((app) => {
              const active = selectedApp?.id === app.id;
              const checked = checkedAppIds.has(app.id);
              const aiPick = aiPicksById[app.id];
              return (
                <div
                  key={app.id}
                  role="button"
                  tabIndex={0}
                  onClick={() => onSelectApp(app)}
                  onKeyDown={(ev) => {
                    if (ev.key === "Enter" || ev.key === " ") {
                      ev.preventDefault();
                      onSelectApp(app);
                    }
                  }}
                  className={`atlas-check-row group flex cursor-pointer items-center justify-between gap-2.5 pr-2.5 pl-1 py-2 ${
                    checked ? "is-checked" : ""
                  }`}
                  style={{
                    borderBottom: "1px solid var(--hairline)",
                    boxShadow: active
                      ? "inset 2px 0 0 var(--accent)"
                      : undefined,
                  }}
                >
                  {/* Accessible checkbox hit target */}
                  <label
                    onClick={(e) => e.stopPropagation()}
                    className="flex h-9 w-8 shrink-0 cursor-pointer items-center justify-center"
                    title={checked ? "取消勾选" : "勾选加入卸载队列"}
                  >
                    <input
                      type="checkbox"
                      className="atlas-row-checkbox"
                      checked={checked}
                      aria-label={`勾选 ${app.name}`}
                      onChange={() => onToggleCheckApp(app.id)}
                    />
                  </label>

                  <div className="flex min-w-0 flex-1 items-start gap-2">
                    <Package
                      className="mt-0.5 h-3.5 w-3.5 shrink-0"
                      style={{
                        color:
                          active || checked
                            ? "var(--accent-text)"
                            : "var(--muted)",
                      }}
                      aria-hidden="true"
                    />
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="truncate-cell text-[12.5px] font-medium">
                          {app.name}
                        </span>
                        {app.version ? (
                          <span
                            className="shrink-0 text-[11px] tabular-nums"
                            style={{ color: "var(--muted)" }}
                          >
                            {app.version}
                          </span>
                        ) : null}
                        {aiPick ? (
                          <span
                            className="inline-flex shrink-0 items-center gap-1 px-1.5 py-0.5 text-[10.5px] font-medium"
                            style={{
                              backgroundColor:
                                aiPick.tier === "safe"
                                  ? "var(--safe-bg)"
                                  : "var(--review-bg)",
                              color:
                                aiPick.tier === "safe"
                                  ? "var(--safe-text)"
                                  : "var(--review-text)",
                            }}
                          >
                            <Sparkles className="h-2.5 w-2.5" aria-hidden="true" />
                            <span>AI 建议</span>
                          </span>
                        ) : null}
                      </div>

                      <div
                        className="truncate-cell text-[11.5px]"
                        style={{ color: "var(--muted)" }}
                      >
                        {app.publisher || "未知发布者"}
                        {app.scope === "user" ? " · 当前用户" : " · 系统级"}
                        {aiPick?.reason ? ` · ${aiPick.reason}` : ""}
                      </div>
                    </div>
                  </div>

                  <div className="flex shrink-0 items-center gap-2">
                    <span
                      className="text-[12px] tabular-nums"
                      style={{ color: "var(--muted)" }}
                    >
                      {app.estimated_bytes > 0
                        ? formatBytes(app.estimated_bytes)
                        : "—"}
                    </span>
                    <button
                      type="button"
                      onClick={(ev) => {
                        ev.stopPropagation();
                        onSelectApp(app);
                        onAskAiApp(app);
                      }}
                      title="问 AI 这个软件能不能卸载"
                      aria-label={`问 AI ${app.name}`}
                      className="flex h-6 w-6 items-center justify-center opacity-0 group-hover:opacity-100 hover:bg-[var(--selected)]"
                      style={{ color: "var(--accent-text)" }}
                    >
                      <MessageCircleQuestion
                        className="h-3.5 w-3.5"
                        aria-hidden="true"
                      />
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </section>
  );
}

interface AppsRightPaneProps {
  width: number;
  allApps: InstalledAppInfo[];
  selectedApp: InstalledAppInfo | null;
  checkedAppIds: Set<string>;
  aiPicksById: Record<string, AiAppPick>;
  leftovers: AppLeftoverItem[];
  scanningLeftovers: boolean;
  cleaningLeftovers: boolean;
  permanentDelete: boolean;
  onSelectApp: (app: InstalledAppInfo) => void;
  onToggleCheckApp: (appId: string) => void;
  onClearCheckedApps: () => void;
  onLaunchUninstaller: (app: InstalledAppInfo) => void;
  onScanLeftovers: (app: InstalledAppInfo) => void;
  onCleanLeftovers: (paths: string[]) => void;
  onOpenPath: (path: string) => void;
  onAskAiLeftover: (item: AppLeftoverItem) => void;
  appsAdvisorTurns: UiChatTurn[];
  appsAdvisorBusy: boolean;
  onSendAppsAdvisor: (q: string) => void;
  onStopAppsAdvisor: () => void;
}

export const AppsRightPane = forwardRef<HTMLElement, AppsRightPaneProps>(
  function AppsRightPane(
    {
      width,
      allApps,
      selectedApp,
      checkedAppIds,
      aiPicksById,
      leftovers,
      scanningLeftovers,
      cleaningLeftovers,
      permanentDelete,
      onSelectApp,
      onToggleCheckApp,
      onClearCheckedApps,
      onLaunchUninstaller,
      onScanLeftovers,
      onCleanLeftovers,
      onOpenPath,
      onAskAiLeftover,
      appsAdvisorTurns,
      appsAdvisorBusy,
      onSendAppsAdvisor,
      onStopAppsAdvisor,
    },
    ref,
  ) {
    const [checkedPaths, setCheckedPaths] = useState<Set<string>>(
      () => new Set(),
    );
    const [promptDraft, setPromptDraft] = useState("");
    const [composing, setComposing] = useState(false);

    useEffect(() => {
      setCheckedPaths(new Set());
    }, [selectedApp?.id]);

    const checkedApps = useMemo(
      () => allApps.filter((a) => checkedAppIds.has(a.id)),
      [allApps, checkedAppIds],
    );
    const checkedAppsTotalBytes = useMemo(
      () => checkedApps.reduce((acc, a) => acc + (a.estimated_bytes || 0), 0),
      [checkedApps],
    );

    const togglePath = (p: string) => {
      setCheckedPaths((prev) => {
        const next = new Set(prev);
        if (next.has(p)) next.delete(p);
        else next.add(p);
        return next;
      });
    };

    const validChecked = leftovers.filter(
      (l) => !l.protected && checkedPaths.has(l.path),
    );
    const checkedBytes = validChecked.reduce((acc, l) => acc + l.bytes, 0);

    const submitPrompt = () => {
      const q = promptDraft.trim();
      if (!q || appsAdvisorBusy) return;
      setPromptDraft("");
      onSendAppsAdvisor(q);
    };

    const aiPickCount = Object.keys(aiPicksById).length;

    return (
      <aside
        ref={ref}
        aria-label="AI 卸载建议与残留扫净"
        style={{ width: `${width}px`, backgroundColor: "var(--bg)" }}
        className="atlas-pane flex shrink-0 flex-col overflow-hidden"
      >
        <header
          data-tauri-drag-region
          className="flex h-12 shrink-0 items-center justify-between pl-4 select-none"
          style={{ borderBottom: "1px solid var(--hairline)" }}
        >
          <span
            data-tauri-drag-region
            className="truncate-cell text-[13px] font-semibold"
          >
            AI 建议与卸载
          </span>
          <div data-tauri-drag-region className="flex-1 self-stretch" />
          <WindowControls />
        </header>

        <div className="atlas-scroll flex-1 space-y-4 overflow-y-auto px-4 py-4 text-[12px]">
          {/* Section 1: Dedicated AI Recommendation & Auto-Check Panel */}
          <section className="space-y-2.5" aria-label="AI 软件筛选建议">
            <div className="flex items-center justify-between gap-2">
              <span className="flex items-center gap-1.5 text-[12.5px] font-semibold">
                <Sparkles
                  className="h-3.5 w-3.5 shrink-0"
                  style={{ color: "var(--accent-text)" }}
                  aria-hidden="true"
                />
                <span>AI 筛选与自动勾选</span>
              </span>
              {aiPickCount > 0 ? (
                <span
                  className="px-1.5 py-0.5 text-[10.5px] font-medium tabular-nums"
                  style={{
                    backgroundColor: "var(--accent-tint)",
                    color: "var(--accent-text)",
                  }}
                >
                  已推荐 {aiPickCount} 款
                </span>
              ) : null}
            </div>

            <p className="text-[11.5px] leading-relaxed" style={{ color: "var(--muted)" }}>
              让 AI 分析本机 {allApps.length} 款软件，自动避开驱动与开发运行库，勾选可疑臃肿/重复软件供你确认。
            </p>

            <button
              type="button"
              data-ai-pick-apps="true"
              disabled={appsAdvisorBusy || allApps.length === 0}
              onClick={() =>
                onSendAppsAdvisor(
                  "请帮我全面分析这台电脑已安装的软件清单，挑出体积偏大、重复功能、捆绑预装或可能不再使用的软件并自动勾选出来，严格保护显卡驱动、VC++/.NET 运行库与主力开发工具。",
                )
              }
              className="atlas-btn-primary flex h-8 w-full items-center justify-center gap-1.5 text-[12px] font-medium"
            >
              {appsAdvisorBusy ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
              ) : (
                <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
              )}
              <span>
                {appsAdvisorBusy
                  ? "AI 正在分析并勾选…"
                  : "让 AI 筛选并勾选建议卸载软件"}
              </span>
            </button>

            {/* Quick preference chips */}
            <div className="flex flex-wrap gap-1.5">
              <button
                type="button"
                disabled={appsAdvisorBusy || allApps.length === 0}
                onClick={() =>
                  onSendAppsAdvisor(
                    "帮我勾选占用超过 300MB 且不影响日常编程/AI 开发的非核心大体积软件。",
                  )
                }
                className="px-2 py-1 text-[11px] transition-colors hover:bg-[var(--hover)] disabled:opacity-45"
                style={{
                  border: "1px solid var(--hairline-strong)",
                  color: "var(--ink)",
                }}
              >
                筛选大体积软件
              </button>
              <button
                type="button"
                disabled={appsAdvisorBusy || allApps.length === 0}
                onClick={() =>
                  onSendAppsAdvisor(
                    "帮我找出功能重复的软件（如多个浏览器、网盘、播放器或捆绑工具）并勾选冗余项。",
                  )
                }
                className="px-2 py-1 text-[11px] transition-colors hover:bg-[var(--hover)] disabled:opacity-45"
                style={{
                  border: "1px solid var(--hairline-strong)",
                  color: "var(--ink)",
                }}
              >
                找重复/捆绑工具
              </button>
            </div>

            {/* Custom AI preference input */}
            <div className="flex items-center gap-1">
              <input
                type="text"
                value={promptDraft}
                onChange={(e) => setPromptDraft(e.target.value)}
                onCompositionStart={() => setComposing(true)}
                onCompositionEnd={() => setComposing(false)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !e.shiftKey && !composing) {
                    e.preventDefault();
                    submitPrompt();
                  }
                }}
                placeholder="输入筛选要求让 AI 勾选，如：不玩游戏了…"
                className="h-7 flex-1 px-2 text-[11.5px]"
                style={{
                  backgroundColor: "var(--surface)",
                  border: "1px solid var(--hairline-strong)",
                  color: "var(--ink)",
                }}
              />
              {appsAdvisorBusy ? (
                <button
                  type="button"
                  onClick={onStopAppsAdvisor}
                  aria-label="停止 AI 分析"
                  className="flex h-7 w-7 shrink-0 items-center justify-center hover:bg-[var(--danger-bg)]"
                  style={{
                    border: "1px solid var(--hairline-strong)",
                    color: "var(--danger-text)",
                  }}
                >
                  <Square className="h-3 w-3 fill-current" aria-hidden="true" />
                </button>
              ) : (
                <button
                  type="button"
                  disabled={!promptDraft.trim() || allApps.length === 0}
                  onClick={submitPrompt}
                  aria-label="发送筛选要求给 AI"
                  className="flex h-7 w-7 shrink-0 items-center justify-center hover:bg-[var(--hover)] disabled:opacity-40"
                  style={{
                    border: "1px solid var(--hairline-strong)",
                    color: "var(--ink)",
                  }}
                >
                  <SendHorizontal className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              )}
            </div>

            {/* Compact AI reply log */}
            {appsAdvisorTurns.length > 0 ? (
              <div
                className="atlas-scroll max-h-44 space-y-2 overflow-y-auto p-2.5 text-[11.5px] leading-relaxed"
                style={{
                  backgroundColor: "var(--surface)",
                  border: "1px solid var(--hairline)",
                }}
              >
                {appsAdvisorTurns.slice(-4).map((t) => {
                  const cleanText =
                    t.role === "assistant"
                      ? stripAppPicksFence(t.content)
                      : t.content;
                  return (
                    <div
                      key={t.id}
                      className="whitespace-pre-wrap break-words"
                      style={{
                        color: t.error
                          ? "var(--danger-text)"
                          : t.role === "user"
                            ? "var(--muted)"
                            : "var(--ink)",
                      }}
                    >
                      {t.role === "user" ? `你：${cleanText}` : cleanText}
                      {t.error ? `错误：${t.error}` : null}
                      {t.streaming ? (
                        <span
                          className="ml-1 inline-block h-3 w-1 animate-pulse align-middle"
                          style={{ backgroundColor: "var(--accent)" }}
                        />
                      ) : null}
                    </div>
                  );
                })}
              </div>
            ) : null}
          </section>

          {/* Section 2: Checked Uninstall Queue (populated by AI auto-check or manual checkbox) */}
          {checkedApps.length > 0 ? (
            <section
              className="space-y-2 pt-3"
              style={{ borderTop: "1px solid var(--hairline)" }}
              aria-label="已勾选待卸载队列"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="flex items-center gap-1.5 font-semibold">
                  <CheckSquare
                    className="h-3.5 w-3.5"
                    style={{ color: "var(--accent-text)" }}
                    aria-hidden="true"
                  />
                  <span>已勾选软件（{checkedApps.length}）</span>
                </span>
                <div className="flex items-center gap-2">
                  {checkedAppsTotalBytes > 0 ? (
                    <span
                      className="text-[11px] font-medium tabular-nums"
                      style={{ color: "var(--safe-text)" }}
                    >
                      约 {formatBytes(checkedAppsTotalBytes)}
                    </span>
                  ) : null}
                  <button
                    type="button"
                    onClick={onClearCheckedApps}
                    className="text-[11px] hover:underline"
                    style={{ color: "var(--muted)" }}
                  >
                    清空
                  </button>
                </div>
              </div>

              <div className="space-y-1">
                {checkedApps.map((app) => {
                  const pick = aiPicksById[app.id];
                  return (
                    <div
                      key={app.id}
                      className="py-1.5"
                      style={{ borderBottom: "1px solid var(--hairline)" }}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <button
                          type="button"
                          onClick={() => onSelectApp(app)}
                          className="truncate-cell text-left text-[12px] font-medium hover:underline"
                          style={{ color: "var(--ink)" }}
                        >
                          {app.name}
                        </button>
                        <span
                          className="shrink-0 text-[11px] tabular-nums"
                          style={{ color: "var(--muted)" }}
                        >
                          {app.estimated_bytes > 0
                            ? formatBytes(app.estimated_bytes)
                            : "—"}
                        </span>
                      </div>
                      {pick?.reason ? (
                        <div
                          className="mt-0.5 text-[11px]"
                          style={{ color: "var(--accent-text)" }}
                        >
                          AI：{pick.reason}
                        </div>
                      ) : null}
                      <div className="mt-1.5 flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => onLaunchUninstaller(app)}
                          className="flex h-6 items-center gap-1 px-2 text-[11px] font-medium hover:bg-[var(--hover)]"
                          style={{
                            border: "1px solid var(--hairline-strong)",
                            color: "var(--ink)",
                          }}
                        >
                          <ExternalLink className="h-3 w-3" aria-hidden="true" />
                          <span>官方卸载</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            onSelectApp(app);
                            onScanLeftovers(app);
                          }}
                          className="flex h-6 items-center gap-1 px-2 text-[11px] hover:bg-[var(--hover)]"
                          style={{
                            border: "1px solid var(--hairline)",
                            color: "var(--muted)",
                          }}
                        >
                          <Search className="h-3 w-3" aria-hidden="true" />
                          <span>扫残留</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => onToggleCheckApp(app.id)}
                          aria-label={`移出勾选 ${app.name}`}
                          className="ml-auto flex h-6 w-6 items-center justify-center hover:bg-[var(--hover)]"
                          style={{ color: "var(--muted)" }}
                        >
                          <X className="h-3 w-3" aria-hidden="true" />
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            </section>
          ) : null}

          {/* Section 3: Active Focused App Detail & Leftovers */}
          <section
            className="space-y-3 pt-3"
            style={{ borderTop: "1px solid var(--hairline)" }}
            aria-label="当前软件详情与残留"
          >
            {!selectedApp ? (
              <div style={{ color: "var(--muted)" }}>
                点击中间任意软件查看安装目录、启动官方卸载程序，或扫描 AppData / ProgramData 隐藏残留。
              </div>
            ) : (
              <div className="space-y-3">
                <div>
                  <div className="text-[13.5px] font-semibold">
                    {selectedApp.name}
                  </div>
                  <div
                    className="mt-0.5 text-[11.5px]"
                    style={{ color: "var(--muted)" }}
                  >
                    {selectedApp.publisher || "未知发布者"}
                    {selectedApp.version ? ` · v${selectedApp.version}` : ""}
                  </div>
                  {selectedApp.install_location ? (
                    <div
                      className="font-mono-code mt-1 break-all text-[11px]"
                      style={{ color: "var(--muted)" }}
                    >
                      {selectedApp.install_location}
                    </div>
                  ) : null}
                </div>

                <div className="grid grid-cols-2 gap-1.5">
                  <button
                    type="button"
                    onClick={() => onLaunchUninstaller(selectedApp)}
                    className="flex h-8 items-center justify-center gap-1 px-2 text-[11.5px] font-medium hover:bg-[var(--hover)]"
                    style={{
                      border: "1px solid var(--hairline-strong)",
                      color: "var(--ink)",
                    }}
                  >
                    <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>官方卸载程序</span>
                  </button>
                  <button
                    type="button"
                    disabled={scanningLeftovers}
                    onClick={() => {
                      setCheckedPaths(new Set());
                      onScanLeftovers(selectedApp);
                    }}
                    className="flex h-8 items-center justify-center gap-1 px-2 text-[11.5px] hover:bg-[var(--hover)] disabled:opacity-45"
                    style={{
                      border: "1px solid var(--hairline-strong)",
                      color: "var(--ink)",
                    }}
                  >
                    {scanningLeftovers ? (
                      <Loader2
                        className="h-3.5 w-3.5 animate-spin"
                        aria-hidden="true"
                      />
                    ) : (
                      <Search className="h-3.5 w-3.5" aria-hidden="true" />
                    )}
                    <span>{scanningLeftovers ? "扫描中…" : "扫描残留"}</span>
                  </button>
                </div>

                {/* Leftovers checklist */}
                <div className="space-y-2 pt-1">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold">
                      关联目录与残留（{leftovers.length}）
                    </span>
                    {leftovers.some((l) => !l.protected) ? (
                      <button
                        type="button"
                        onClick={() => {
                          const cleanable = leftovers.filter(
                            (l) => !l.protected,
                          );
                          if (validChecked.length === cleanable.length) {
                            setCheckedPaths(new Set());
                          } else {
                            setCheckedPaths(
                              new Set(cleanable.map((l) => l.path)),
                            );
                          }
                        }}
                        className="text-[11px] hover:underline"
                        style={{ color: "var(--accent-text)" }}
                      >
                        全选/反选
                      </button>
                    ) : null}
                  </div>

                  {leftovers.length === 0 ? (
                    <div
                      className="text-[11.5px]"
                      style={{ color: "var(--muted)" }}
                    >
                      {scanningLeftovers
                        ? "正在扫描…"
                        : "点击「扫描残留」查看 AppData、ProgramData 及开始菜单关联项。"}
                    </div>
                  ) : (
                    <div className="space-y-1">
                      {leftovers.map((l) => (
                        <div
                          key={l.path}
                          className="group flex items-start gap-2 py-1.5"
                          style={{ borderBottom: "1px solid var(--hairline)" }}
                        >
                          <input
                            type="checkbox"
                            disabled={l.protected}
                            checked={!l.protected && checkedPaths.has(l.path)}
                            onChange={() => togglePath(l.path)}
                            className="atlas-row-checkbox mt-0.5 shrink-0"
                          />
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center justify-between gap-2">
                              <span className="truncate-cell font-medium">
                                {l.name}
                              </span>
                              <span className="shrink-0 text-[11px] tabular-nums">
                                {formatBytes(l.bytes)}
                              </span>
                            </div>
                            <div
                              className="truncate-cell font-mono-code text-[10.5px]"
                              style={{ color: "var(--muted)" }}
                              title={l.path}
                            >
                              {l.location_kind} · {l.path}
                            </div>
                          </div>
                          <div className="flex shrink-0 items-center gap-0.5 opacity-0 group-hover:opacity-100">
                            <button
                              type="button"
                              onClick={() => onOpenPath(l.path)}
                              title="打开目录"
                              aria-label={`打开 ${l.name}`}
                              className="flex h-6 w-6 items-center justify-center hover:bg-[var(--hover)]"
                              style={{ color: "var(--muted)" }}
                            >
                              <FolderOpen className="h-3 w-3" aria-hidden="true" />
                            </button>
                            <button
                              type="button"
                              onClick={() => onAskAiLeftover(l)}
                              title="问 AI 能不能删"
                              aria-label={`问 AI ${l.name}`}
                              className="flex h-6 w-6 items-center justify-center hover:bg-[var(--hover)]"
                              style={{ color: "var(--accent-text)" }}
                            >
                              <MessageCircleQuestion
                                className="h-3 w-3"
                                aria-hidden="true"
                              />
                            </button>
                          </div>
                        </div>
                      ))}

                      {validChecked.length > 0 ? (
                        <button
                          type="button"
                          disabled={cleaningLeftovers}
                          onClick={() => {
                            onCleanLeftovers(validChecked.map((v) => v.path));
                            setCheckedPaths(new Set());
                          }}
                          className="mt-2 flex h-8 w-full items-center justify-center gap-1.5 text-[12px] font-medium"
                          style={{
                            backgroundColor: "var(--danger-solid)",
                            color: "#fff",
                          }}
                        >
                          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>
                            {cleaningLeftovers
                              ? "清理中…"
                              : `${permanentDelete ? "永久删除" : "移入回收站"}已选（${validChecked.length} 项 · ${formatBytes(checkedBytes)}）`}
                          </span>
                        </button>
                      ) : null}
                    </div>
                  )}
                </div>
              </div>
            )}
          </section>
        </div>
      </aside>
    );
  },
);
