import { useId, useMemo, useRef, useState } from "react";
import {
  ArrowRight,
  FolderOpen,
  Info,
  Loader2,
  MessageCircleQuestion,
  RefreshCw,
  Share2,
  Shield,
  ShieldCheck,
  ShieldOff,
  Skull,
} from "lucide-react";
import { useI18n } from "../i18n";
import type {
  AiStorageSnapshot,
  DeepCleanCategoryId,
  DeepCleanItem,
  DeepCleanSnapshot,
  VscdbCompactOutcome,
  ZombieScanSnapshot,
} from "../types/atlas";
import { formatBytes, formatBytesCapped, formatObservedTime } from "../utils/format";
import { AiStorageClinicPane } from "./AiStorageClinicPane";

type CleanTabId = "ai_storage" | DeepCleanCategoryId;

const TABS: CleanTabId[] = [
  "ai_storage",
  "ai_care",
  "dev_caches",
  "system_junk",
  "installers",
];

interface DeepCleanCenterPaneProps {
  snapshot: DeepCleanSnapshot | null;
  scanning: boolean;
  checkedIds: Set<string>;
  aiStorageSnap: AiStorageSnapshot | null;
  aiStorageScanning: boolean;
  compactingDbPath: string | null;
  lastCompactOutcome: VscdbCompactOutcome | null;
  zombieSnap: ZombieScanSnapshot | null;
  onToggleItem: (id: string) => void;
  onToggleCategorySafe: (category: DeepCleanCategoryId) => void;
  onRescan: () => void;
  onRescanAiStorage: () => void;
  onCompactVscdb: (dbPath: string, tempDir: string | null) => void;
  onPickVscdbTempDir: (dbPath: string) => Promise<string | null>;
  onCleanAiStoragePaths: (items: DeepCleanItem[]) => void;
  onJumpRuntimeZombies: () => void;
  onOpenReceipt: () => void;
  onOpenPath: (path: string) => void;
  onToggleWhitelist: (item: DeepCleanItem) => void;
  onAskAiItem: (item: DeepCleanItem) => void;
  onNotify: (tone: "info" | "ok" | "err", msg: string) => void;
}

export function DeepCleanCenterPane({
  snapshot,
  scanning,
  checkedIds,
  aiStorageSnap,
  aiStorageScanning,
  compactingDbPath,
  lastCompactOutcome,
  zombieSnap,
  onToggleItem,
  onToggleCategorySafe,
  onRescan,
  onRescanAiStorage,
  onCompactVscdb,
  onPickVscdbTempDir,
  onCleanAiStoragePaths,
  onJumpRuntimeZombies,
  onOpenReceipt,
  onOpenPath,
  onToggleWhitelist,
  onAskAiItem,
  onNotify,
}: DeepCleanCenterPaneProps) {
  const { locale, t } = useI18n();
  const [activeTab, setActiveTab] = useState<CleanTabId>("ai_storage");
  const tabBaseId = useId();
  const tabRefs = useRef<Record<string, HTMLButtonElement | null>>({});

  const tabLabel = (id: CleanTabId): string => {
    switch (id) {
      case "ai_storage":
        return t("clean.tab.ai_storage");
      case "ai_care":
        return t("clean.tab.ai_care");
      case "dev_caches":
        return t("clean.tab.dev_caches");
      case "system_junk":
        return t("clean.tab.system_junk");
      case "installers":
        return t("clean.tab.installers");
    }
  };

  const categoryMap = useMemo(() => {
    const map = new Map<
      DeepCleanCategoryId,
      {
        total_bytes: number;
        safe_bytes: number;
        item_count: number;
        safe_count: number;
      }
    >();
    for (const c of snapshot?.categories ?? []) {
      map.set(c.category, c);
    }
    return map;
  }, [snapshot]);

  const tabItems = useMemo(() => {
    if (activeTab === "ai_storage") return [];
    return (snapshot?.items ?? []).filter((it) => it.category === activeTab);
  }, [snapshot, activeTab]);

  const groupedItems = useMemo(() => {
    const groups: {
      name: string;
      items: DeepCleanItem[];
      totalBytes: number;
    }[] = [];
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
      setActiveTab(nextTab);
      const btn = tabRefs.current[nextTab];
      btn?.focus();
      btn?.scrollIntoView({ block: "nearest", inline: "nearest" });
    }
  };

  const busy = scanning || aiStorageScanning;

  return (
    <section
      aria-label={t("clean.aria")}
      className="atlas-pane flex min-w-0 flex-1 flex-col overflow-hidden"
      style={{ backgroundColor: "var(--surface)" }}
    >
      {/* Top 48px Draggable Header */}
      <header
        data-tauri-drag-region
        className="scan-line-host flex h-12 shrink-0 items-center justify-between gap-3 px-4 select-none"
        data-scanning={busy ? "true" : "false"}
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
            {t("clean.title")}
          </h1>
          {snapshot ? (
            <span
              data-tauri-drag-region
              className="pane-hide-narrow text-[11.5px] tabular-nums"
              style={{ color: "var(--muted)" }}
            >
              {t("clean.scannedAt", {
                time: formatObservedTime(snapshot.scanned_at_s, locale),
              })}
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
              className="pane-hide-narrow text-[12px] font-medium tabular-nums"
              style={{ color: "var(--safe-text)" }}
            >
              {t("clean.safeReclaimable", {
                size: formatBytesCapped(snapshot.safe_bytes, false),
              })}
            </span>
          ) : null}

          {snapshot || aiStorageSnap ? (
            <button
              type="button"
              onClick={onOpenReceipt}
              className="flex h-7 items-center gap-1.5 px-2.5 text-[12px] transition-colors hover:bg-[var(--hover)]"
              style={{
                border: "1px solid var(--hairline-strong)",
                color: "var(--ink)",
              }}
            >
              <Share2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t("common.shareReceipt")}</span>
            </button>
          ) : null}

          <button
            type="button"
            disabled={busy}
            onClick={() => {
              onRescan();
              onRescanAiStorage();
            }}
            className="flex h-7 items-center gap-1.5 px-2.5 text-[12px] transition-colors hover:bg-[var(--hover)] disabled:opacity-45"
            style={{
              border: "1px solid var(--hairline-strong)",
              color: "var(--ink)",
            }}
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${busy ? "animate-spin" : ""}`}
              aria-hidden="true"
            />
            <span>{busy ? t("common.scanning") : t("common.rescan")}</span>
          </button>
        </div>
      </header>

      {/* Single-Row Accessible Tablist */}
      <div
        role="tablist"
        aria-label={t("clean.tabsAria")}
        className="atlas-tablist shrink-0 px-3 select-none"
      >
        {TABS.map((tabId, idx) => {
          const selected = activeTab === tabId;
          const isAiStorage = tabId === "ai_storage";
          const meta = isAiStorage ? null : categoryMap.get(tabId);
          const badgeBytes = isAiStorage
            ? aiStorageSnap?.safe_reclaimable_bytes ?? 0
            : meta?.total_bytes ?? 0;

          return (
            <button
              key={tabId}
              ref={(el) => {
                tabRefs.current[tabId] = el;
              }}
              id={`${tabBaseId}-tab-${tabId}`}
              type="button"
              role="tab"
              aria-selected={selected}
              tabIndex={selected ? 0 : -1}
              onClick={() => setActiveTab(tabId)}
              onKeyDown={(e) => handleTabKeyDown(e, idx)}
              className="atlas-tab"
            >
              <span>{tabLabel(tabId)}</span>
              {badgeBytes > 0 ? (
                <span
                  className="text-[11px] tabular-nums"
                  style={{
                    color: selected
                      ? "var(--accent-text)"
                      : isAiStorage
                        ? "var(--safe-text)"
                        : "var(--muted)",
                  }}
                >
                  {formatBytesCapped(badgeBytes, false)}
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
        {activeTab === "ai_storage" ? (
          <AiStorageClinicPane
            snapshot={aiStorageSnap}
            scanning={aiStorageScanning}
            compactingDbPath={compactingDbPath}
            lastCompactOutcome={lastCompactOutcome}
            onRescan={onRescanAiStorage}
            onCompactVscdb={onCompactVscdb}
            onPickTempDir={onPickVscdbTempDir}
            onOpenPath={onOpenPath}
            onCleanPaths={onCleanAiStoragePaths}
            onNotify={onNotify}
          />
        ) : !snapshot && scanning ? (
          <div
            className="flex h-48 flex-col items-center justify-center gap-2.5 text-[12.5px]"
            style={{ color: "var(--muted)" }}
          >
            <Loader2 className="h-5 w-5 animate-spin" aria-hidden="true" />
            <div>{t("clean.scanningMsg")}</div>
          </div>
        ) : !snapshot ? (
          <div
            className="flex h-48 flex-col items-center justify-center gap-3 text-[12.5px]"
            style={{ color: "var(--muted)" }}
          >
            <div>{t("clean.notScanned")}</div>
            <button
              type="button"
              onClick={onRescan}
              className="atlas-btn-primary h-8 px-4 text-[12.5px] font-medium"
            >
              {t("clean.startScan")}
            </button>
          </div>
        ) : (
          <div className="mx-auto max-w-[760px] space-y-5">
            {/* Cross-Module Linked Zombie MCP Summary Banner inside AI Care */}
            {activeTab === "ai_care" &&
            zombieSnap &&
            zombieSnap.confirmed_count > 0 ? (
              <div
                className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-[12px]"
                style={{
                  backgroundColor: "var(--danger-bg)",
                  border: "1px solid var(--danger-text)",
                }}
              >
                <span
                  className="flex items-center gap-2 font-medium tabular-nums"
                  style={{ color: "var(--danger-text)" }}
                >
                  <Skull className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>
                    {t("clean.zombieBanner", {
                      count: zombieSnap.confirmed_count,
                      size: formatBytes(
                        zombieSnap.confirmed_reclaimable_rss_bytes,
                      ),
                    })}
                    {zombieSnap.reclaimable_ports.length > 0
                      ? t("clean.zombieBannerPorts", {
                          ports: zombieSnap.reclaimable_ports
                            .map((p) => `:${p}`)
                            .join(", "),
                        })
                      : ""}
                  </span>
                </span>
                <button
                  type="button"
                  onClick={onJumpRuntimeZombies}
                  className="inline-flex items-center gap-1 text-[11.5px] font-medium underline"
                  style={{ color: "var(--ink)" }}
                >
                  <span>{t("clean.zombieBannerAction")}</span>
                  <ArrowRight className="h-3 w-3" aria-hidden="true" />
                </button>
              </div>
            ) : null}

            {/* Compact Tab Toolbar */}
            <div className="flex items-center justify-between gap-2">
              <div className="text-[12px]" style={{ color: "var(--muted)" }}>
                {activeTab === "ai_care"
                  ? t("clean.desc.ai_care")
                  : activeTab === "dev_caches"
                    ? t("clean.desc.dev_caches")
                    : activeTab === "system_junk"
                      ? t("clean.desc.system_junk")
                      : t("clean.desc.installers")}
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
                  {allSafeCheckedInTab
                    ? t("clean.deselectSafeTab")
                    : t("clean.selectSafeTab")}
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
                {t("clean.emptyCategory")}
              </div>
            ) : (
              groupedItems.map((group) => (
                <div key={group.name} className="space-y-1">
                  <div
                    className="flex items-center justify-between pt-2 pb-1.5"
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
                            aria-label={item.title}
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
                                  {t("common.whitelisted")}
                                </span>
                              ) : item.tier === "safe" ? (
                                <span
                                  className="px-1.5 py-0.5 text-[10.5px]"
                                  style={{
                                    backgroundColor: "var(--safe-bg)",
                                    color: "var(--safe-text)",
                                  }}
                                >
                                  {t("common.safe")}
                                </span>
                              ) : item.tier === "advisory" ? (
                                <span
                                  className="inline-flex items-center gap-1 px-1.5 py-0.5 text-[10.5px]"
                                  style={{
                                    backgroundColor: "var(--selected)",
                                    color: "var(--muted)",
                                  }}
                                >
                                  <Info
                                    className="h-2.5 w-2.5"
                                    aria-hidden="true"
                                  />
                                  {t("common.advisory")}
                                </span>
                              ) : item.is_stale_highlight ? (
                                <span
                                  className="px-1.5 py-0.5 text-[10.5px]"
                                  style={{
                                    backgroundColor: "var(--review-bg)",
                                    color: "var(--review-text)",
                                  }}
                                >
                                  {t("clean.staleDays", {
                                    days: item.stale_days,
                                  })}
                                </span>
                              ) : (
                                <span
                                  className="px-1.5 py-0.5 text-[10.5px]"
                                  style={{
                                    backgroundColor: "var(--review-bg)",
                                    color: "var(--review-text)",
                                  }}
                                >
                                  {t("common.review")}
                                </span>
                              )}
                            </div>

                            <div
                              className="mt-0.5 text-[11.5px] leading-snug"
                              style={{ color: "var(--muted)" }}
                            >
                              {item.reason}
                            </div>

                            {item.action_kind === "empty_recycle_bin" ? (
                              <div
                                className="mt-0.5 text-[11px]"
                                style={{ color: "var(--danger-text)" }}
                              >
                                {t("clean.emptyRecycleBinExclusive")}
                              </div>
                            ) : null}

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
                                  title={t("common.openFolder")}
                                  aria-label={`${t("common.openFolder")} ${item.title}`}
                                  className="flex h-6 w-6 items-center justify-center hover:bg-[var(--selected)]"
                                  style={{ color: "var(--muted)" }}
                                >
                                  <FolderOpen
                                    className="h-3.5 w-3.5"
                                    aria-hidden="true"
                                  />
                                </button>
                              ) : null}

                              <button
                                type="button"
                                onClick={() => onAskAiItem(item)}
                                title={t("common.askAi")}
                                aria-label={`${t("common.askAi")} ${item.title}`}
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
                                      ? t("clean.removeWhitelist")
                                      : t("clean.addWhitelist")
                                  }
                                  aria-label={
                                    item.whitelisted
                                      ? t("clean.removeWhitelist")
                                      : t("clean.addWhitelist")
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
            {activeTab === "ai_care" &&
            snapshot.protected_summary.length > 0 ? (
              <details
                className="atlas-disclosure pt-2"
                style={{ borderTop: "1px solid var(--hairline)" }}
              >
                <summary
                  className="text-[12px] font-medium"
                  style={{ color: "var(--muted)" }}
                >
                  <Shield className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{t("clean.redlinesTitle")}</span>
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
