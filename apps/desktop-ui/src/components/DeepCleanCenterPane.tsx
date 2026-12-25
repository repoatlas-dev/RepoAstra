import { useId, useMemo, useRef, useState } from "react";
import {
  FolderOpen,
  Info,
  Loader2,
  MessageCircleQuestion,
  RefreshCw,
  Shield,
  ShieldCheck,
  ShieldOff,
} from "lucide-react";
import type {
  DeepCleanCategoryId,
  DeepCleanItem,
  DeepCleanSnapshot,
} from "../types/atlas";
import { formatBytesCapped, formatObservedTime } from "../utils/format";

const TABS: { id: DeepCleanCategoryId; label: string }[] = [
  { id: "ai_care", label: "AI 工具清理" },
  { id: "dev_caches", label: "全局开发缓存" },
  { id: "system_junk", label: "系统与应用垃圾" },
  { id: "installers", label: "残余安装包" },
];

interface DeepCleanCenterPaneProps {
  snapshot: DeepCleanSnapshot | null;
  scanning: boolean;
  checkedIds: Set<string>;
  onToggleItem: (id: string) => void;
  onToggleCategorySafe: (category: DeepCleanCategoryId) => void;
  onRescan: () => void;
  onOpenPath: (path: string) => void;
  onToggleWhitelist: (item: DeepCleanItem) => void;
  onAskAiItem: (item: DeepCleanItem) => void;
}

export function DeepCleanCenterPane({
  snapshot,
  scanning,
  checkedIds,
  onToggleItem,
  onToggleCategorySafe,
  onRescan,
  onOpenPath,
  onToggleWhitelist,
  onAskAiItem,
}: DeepCleanCenterPaneProps) {
  const [activeTab, setActiveTab] = useState<DeepCleanCategoryId>("ai_care");
  const tabBaseId = useId();
  const tabRefs = useRef<Record<string, HTMLButtonElement | null>>({});

  const categoryMap = useMemo(() => {
    const map = new Map<
      DeepCleanCategoryId,
      { total_bytes: number; safe_bytes: number; item_count: number; safe_count: number }
    >();
    for (const c of snapshot?.categories ?? []) {
      map.set(c.category, c);
    }
    return map;
  }, [snapshot]);

  const tabItems = useMemo(() => {
    return (snapshot?.items ?? []).filter((it) => it.category === activeTab);
  }, [snapshot, activeTab]);

  const groupedItems = useMemo(() => {
    const groups: { name: string; items: DeepCleanItem[]; totalBytes: number }[] = [];
    const byName = new Map<string, DeepCleanItem[]>();
    for (const it of tabItems) {
      const list = byName.get(it.group) ?? [];
      list.push(it);
      byName.set(it.group, list);
    }
    for (const [name, items] of byName.entries()) {
      const totalBytes = items
        .filter((i) => !i.whitelisted)
        .reduce((acc, i) => acc + i.bytes, 0);
      groups.push({ name, items, totalBytes });
    }
    groups.sort((a, b) => b.totalBytes - a.totalBytes);
    return groups;
  }, [tabItems]);

  const safeCheckableInTab = useMemo(
    () =>
      tabItems.filter(
        (it) =>
          !it.whitelisted &&
          it.tier === "safe" &&
          it.action_kind !== "advisory_only",
      ),
    [tabItems],
  );

  const allSafeCheckedInTab =
    safeCheckableInTab.length > 0 &&
    safeCheckableInTab.every((it) => checkedIds.has(it.id));

  const handleTabKeyDown = (
    e: React.KeyboardEvent<HTMLButtonElement>,
    idx: number,
  ) => {
    let nextIdx: number | null = null;
    if (e.key === "ArrowRight") nextIdx = (idx + 1) % TABS.length;
    else if (e.key === "ArrowLeft")
      nextIdx = (idx - 1 + TABS.length) % TABS.length;
    else if (e.key === "Home") nextIdx = 0;
    else if (e.key === "End") nextIdx = TABS.length - 1;

    if (nextIdx != null) {
      e.preventDefault();
      const nextTab = TABS[nextIdx];
      setActiveTab(nextTab.id);
      const btn = tabRefs.current[nextTab.id];
      btn?.focus();
      btn?.scrollIntoView({ block: "nearest", inline: "nearest" });
    }
  };

  return (
    <section
      aria-label="深度清理工作区"
      className="atlas-pane flex min-w-0 flex-1 flex-col overflow-hidden"
      style={{ backgroundColor: "var(--surface)" }}
    >
      {/* Top 48px Draggable Header */}
      <header
        data-tauri-drag-region
        className="scan-line-host flex h-12 shrink-0 items-center justify-between gap-3 px-4 select-none"
        data-scanning={scanning ? "true" : "false"}
        style={{ borderBottom: "1px solid var(--hairline)" }}
      >
        <div
          data-tauri-drag-region
          className="flex min-w-0 items-baseline gap-2.5"
        >
          <h1
            data-tauri-drag-region
            className="truncate-cell text-[14px] font-semibold tracking-tight"
          >
            深度清理
          </h1>
          {snapshot ? (
            <span
              data-tauri-drag-region
              className="pane-hide-narrow text-[11.5px] tabular-nums"
              style={{ color: "var(--muted)" }}
            >
              {formatObservedTime(snapshot.scanned_at_s)}扫描
              {snapshot.scan_duration_ms > 0
                ? ` · ${snapshot.scan_duration_ms}ms`
                : ""}
            </span>
          ) : null}
        </div>

        <div data-tauri-drag-region className="flex-1 self-stretch" />

        <div className="flex shrink-0 items-center gap-2">
          {snapshot ? (
            <span
              className="text-[12px] font-medium tabular-nums"
              style={{ color: "var(--safe-text)" }}
            >
              安全可释 {formatBytesCapped(snapshot.safe_bytes, false)}
            </span>
          ) : null}
          <button
            type="button"
            disabled={scanning}
            onClick={onRescan}
            className="flex h-7 items-center gap-1.5 px-2.5 text-[12px] transition-colors hover:bg-[var(--hover)] disabled:opacity-45"
            style={{
              border: "1px solid var(--hairline-strong)",
              color: "var(--ink)",
            }}
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${scanning ? "animate-spin" : ""}`}
              aria-hidden="true"
            />
            <span>{scanning ? "扫描中" : "重新扫描"}</span>
          </button>
        </div>
      </header>

      {/* Single-Row Accessible Tablist (modern-web-guidance `tabs`) */}
      <div
        role="tablist"
        aria-label="深度清理分类"
        className="atlas-tablist shrink-0 px-3 select-none"
      >
        {TABS.map((t, idx) => {
          const selected = activeTab === t.id;
          const meta = categoryMap.get(t.id);
          return (
            <button
              key={t.id}
              ref={(el) => {
                tabRefs.current[t.id] = el;
              }}
              id={`${tabBaseId}-tab-${t.id}`}
              type="button"
              role="tab"
              aria-selected={selected}
              tabIndex={selected ? 0 : -1}
              onClick={() => setActiveTab(t.id)}
              onKeyDown={(e) => handleTabKeyDown(e, idx)}
              className="atlas-tab"
            >
              <span>{t.label}</span>
              {meta && meta.total_bytes > 0 ? (
                <span
                  className="text-[11px] tabular-nums"
                  style={{
                    color: selected ? "var(--accent-text)" : "var(--muted)",
                  }}
                >
                  {formatBytesCapped(meta.total_bytes, false)}
                </span>
              ) : meta && meta.item_count > 0 ? (
                <span
                  className="text-[11px] tabular-nums"
                  style={{ color: "var(--muted)" }}
                >
                  {meta.item_count}
                </span>
              ) : null}
            </button>
          );
        })}
      </div>

      {/* Tabpanel Body */}
      <div
        role="tabpanel"
        aria-labelledby={`${tabBaseId}-tab-${activeTab}`}
        className="atlas-scroll flex-1 overflow-y-auto px-5 py-4"
      >
        {!snapshot && scanning ? (
          <div
            className="flex h-48 flex-col items-center justify-center gap-2.5 text-[12.5px]"
            style={{ color: "var(--muted)" }}
          >
            <Loader2 className="h-5 w-5 animate-spin" aria-hidden="true" />
            <div>正在用 Win32 并行引擎扫描 AI 缓存、开发包与安装包…</div>
          </div>
        ) : !snapshot ? (
          <div
            className="flex h-48 flex-col items-center justify-center gap-3 text-[12.5px]"
            style={{ color: "var(--muted)" }}
          >
            <div>尚未执行深度清理扫描</div>
            <button
              type="button"
              onClick={onRescan}
              className="atlas-btn-primary h-8 px-4 text-[12.5px] font-medium"
            >
              开始扫描
            </button>
          </div>
        ) : (
          <div className="mx-auto max-w-[760px] space-y-5">
            {/* Compact Tab Toolbar */}
            <div className="flex items-center justify-between gap-2">
              <div className="text-[12px]" style={{ color: "var(--muted)" }}>
                {activeTab === "ai_care"
                  ? "仅针对 AI 工具运行缓存、日志与临时工作树，严格保护配置、记忆与技能目录。"
                  : activeTab === "dev_caches"
                    ? "全局包管理器下载与构建缓存，清理后按需自动重拉，不影响现有源码。"
                    : activeTab === "system_junk"
                      ? "当前用户临时目录、崩溃转储、浏览器与 IDE 可再生缓存，不触碰登录态与书签。"
                      : "下载目录与桌面的残余安装程序，全部默认不勾选，确认无用后再删。"}
              </div>
              {safeCheckableInTab.length > 0 ? (
                <button
                  type="button"
                  onClick={() => onToggleCategorySafe(activeTab)}
                  className="shrink-0 px-2 py-1 text-[11.5px] transition-colors hover:bg-[var(--hover)]"
                  style={{
                    color: "var(--accent-text)",
                    border: "1px solid var(--hairline)",
                  }}
                >
                  {allSafeCheckedInTab ? "取消全选安全项" : "全选本页安全项"}
                </button>
              ) : null}
            </div>

            {groupedItems.length === 0 ? (
              <div
                className="py-10 text-center text-[12.5px]"
                style={{
                  color: "var(--muted)",
                  borderTop: "1px solid var(--hairline)",
                }}
              >
                当前分类未发现超过 64 KB 的可清理项目，硬盘很干净。
              </div>
            ) : (
              groupedItems.map((group) => (
                <div key={group.name} className="space-y-1">
                  <div
                    className="flex items-center justify-between pb-1.5 pt-2"
                    style={{ borderBottom: "1px solid var(--hairline)" }}
                  >
                    <span className="text-[12px] font-semibold">
                      {group.name}
                    </span>
                    <span
                      className="text-[11.5px] tabular-nums"
                      style={{ color: "var(--muted)" }}
                    >
                      {formatBytesCapped(group.totalBytes, false)}
                    </span>
                  </div>

                  <div>
                    {group.items.map((item) => {
                      const isAdvisory = item.action_kind === "advisory_only";
                      const disabled = isAdvisory || item.whitelisted;
                      const checked = !disabled && checkedIds.has(item.id);

                      return (
                        <div
                          key={item.id}
                          className="group flex items-start gap-2.5 px-2 py-2.5 transition-colors hover:bg-[var(--hover)]"
                          style={{
                            borderBottom: "1px solid var(--hairline)",
                            opacity: item.whitelisted ? 0.55 : 1,
                          }}
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            disabled={disabled}
                            onChange={() => onToggleItem(item.id)}
                            aria-label={`选择 ${item.title}`}
                            className="mt-0.5 shrink-0"
                          />

                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span
                                className="text-[12.5px] font-medium"
                                style={{ color: "var(--ink)" }}
                              >
                                {item.title}
                              </span>

                              {item.whitelisted ? (
                                <span
                                  className="px-1.5 py-0.5 text-[10.5px]"
                                  style={{
                                    backgroundColor: "var(--selected)",
                                    color: "var(--muted)",
                                  }}
                                >
                                  已白名单
                                </span>
                              ) : item.tier === "safe" ? (
                                <span
                                  className="px-1.5 py-0.5 text-[10.5px]"
                                  style={{
                                    backgroundColor: "var(--safe-bg)",
                                    color: "var(--safe-text)",
                                  }}
                                >
                                  安全
                                </span>
                              ) : item.tier === "advisory" ? (
                                <span
                                  className="inline-flex items-center gap-1 px-1.5 py-0.5 text-[10.5px]"
                                  style={{
                                    backgroundColor: "var(--selected)",
                                    color: "var(--muted)",
                                  }}
                                >
                                  <Info className="h-2.5 w-2.5" aria-hidden="true" />
                                  只读提示
                                </span>
                              ) : item.is_stale_highlight ? (
                                <span
                                  className="px-1.5 py-0.5 text-[10.5px]"
                                  style={{
                                    backgroundColor: "var(--review-bg)",
                                    color: "var(--review-text)",
                                  }}
                                >
                                  陈旧 · {item.stale_days}天
                                </span>
                              ) : (
                                <span
                                  className="px-1.5 py-0.5 text-[10.5px]"
                                  style={{
                                    backgroundColor: "var(--review-bg)",
                                    color: "var(--review-text)",
                                  }}
                                >
                                  需确认
                                </span>
                              )}
                            </div>

                            <div
                              className="mt-0.5 text-[11.5px] leading-snug"
                              style={{ color: "var(--muted)" }}
                            >
                              {item.reason}
                            </div>

                            {item.path ? (
                              <div
                                className="truncate-cell font-mono-code mt-0.5 text-[11px] opacity-75"
                                style={{ color: "var(--muted)" }}
                                title={item.path}
                              >
                                {item.path}
                              </div>
                            ) : null}
                          </div>

                          <div className="flex shrink-0 flex-col items-end gap-1">
                            <span
                              className="text-[12.5px] font-medium tabular-nums"
                              style={{
                                color:
                                  item.tier === "safe" && !item.whitelisted
                                    ? "var(--safe-text)"
                                    : "var(--ink)",
                              }}
                            >
                              {formatBytesCapped(item.bytes, item.capped)}
                            </span>

                            <div className="flex items-center gap-0.5 opacity-0 transition-opacity group-hover:opacity-100 group-focus-within:opacity-100">
                              {item.path ? (
                                <button
                                  type="button"
                                  onClick={() => onOpenPath(item.path)}
                                  title="在资源管理器中打开"
                                  aria-label={`打开 ${item.title} 所在目录`}
                                  className="flex h-6 w-6 items-center justify-center hover:bg-[var(--selected)]"
                                  style={{ color: "var(--muted)" }}
                                >
                                  <FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />
                                </button>
                              ) : null}

                              <button
                                type="button"
                                onClick={() => onAskAiItem(item)}
                                title="问 AI 这项能不能删"
                                aria-label={`问 AI 关于 ${item.title}`}
                                className="flex h-6 w-6 items-center justify-center hover:bg-[var(--selected)]"
                                style={{ color: "var(--accent-text)" }}
                              >
                                <MessageCircleQuestion
                                  className="h-3.5 w-3.5"
                                  aria-hidden="true"
                                />
                              </button>

                              {item.path && !isAdvisory ? (
                                <button
                                  type="button"
                                  onClick={() => onToggleWhitelist(item)}
                                  title={
                                    item.whitelisted
                                      ? "移出白名单"
                                      : "加入白名单（以后永远跳过）"
                                  }
                                  aria-label={
                                    item.whitelisted
                                      ? `将 ${item.title} 移出白名单`
                                      : `将 ${item.title} 加入白名单`
                                  }
                                  className="flex h-6 w-6 items-center justify-center hover:bg-[var(--selected)]"
                                  style={{
                                    color: item.whitelisted
                                      ? "var(--safe-text)"
                                      : "var(--muted)",
                                  }}
                                >
                                  {item.whitelisted ? (
                                    <ShieldCheck
                                      className="h-3.5 w-3.5"
                                      aria-hidden="true"
                                    />
                                  ) : (
                                    <ShieldOff
                                      className="h-3.5 w-3.5"
                                      aria-hidden="true"
                                    />
                                  )}
                                </button>
                              ) : null}
                            </div>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              ))
            )}

            {/* Transparent Hard-Protected Zones Disclosure inside AI Care tab */}
            {activeTab === "ai_care" && snapshot.protected_summary.length > 0 ? (
              <details
                className="atlas-disclosure pt-2"
                style={{ borderTop: "1px solid var(--hairline)" }}
              >
                <summary
                  className="text-[12px] font-medium"
                  style={{ color: "var(--muted)" }}
                >
                  <Shield className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>红线保护目录（扫描与清理强制跳过）</span>
                </summary>
                <ul
                  className="mt-2 space-y-1 pl-5 text-[11.5px]"
                  style={{ color: "var(--muted)" }}
                >
                  {snapshot.protected_summary.map((line) => (
                    <li key={line} className="list-disc">
                      {line}
                    </li>
                  ))}
                </ul>
              </details>
            ) : null}
          </div>
        )}
      </div>
    </section>
  );
}
