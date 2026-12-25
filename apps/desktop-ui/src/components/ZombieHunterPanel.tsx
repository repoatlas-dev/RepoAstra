import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Cpu,
  Loader2,
  MessageCircleQuestion,
  RefreshCw,
  Share2,
  ShieldCheck,
  Skull,
  Terminal,
} from "lucide-react";
import { useI18n } from "../i18n";
import type {
  ZombieKillOutcome,
  ZombieKillTarget,
  ZombieProcessItem,
  ZombieScanSnapshot,
  ZombieTier,
} from "../types/atlas";
import { formatBytes, formatDurationSeconds } from "../utils/format";

export function normalizeZombieTier(tier: ZombieTier): "L1" | "L2" | "L3" {
  if (tier === "L1_confirmed" || tier === "ConfirmedZombie") return "L1";
  if (tier === "L2_review" || tier === "NeedsReview") return "L2";
  return "L3";
}

interface ZombieHunterPanelProps {
  snapshot: ZombieScanSnapshot | null;
  scanning: boolean;
  killing: boolean;
  lastOutcomes: ZombieKillOutcome[];
  onScan: () => void;
  onKillTargets: (targets: ZombieKillTarget[]) => void;
  onAskAiZombie: (item: ZombieProcessItem) => void;
  onOpenReceipt?: () => void;
}

export function ZombieHunterPanel({
  snapshot,
  scanning,
  killing,
  lastOutcomes,
  onScan,
  onKillTargets,
  onAskAiZombie,
  onOpenReceipt,
}: ZombieHunterPanelProps) {
  const { locale, isZh, t } = useI18n();
  const [tierTab, setTierTab] = useState<"L1" | "L2" | "L3">("L1");
  const [checkedPids, setCheckedPids] = useState<Set<number>>(() => new Set());
  const [expandedPids, setExpandedPids] = useState<Set<number>>(
    () => new Set(),
  );
  const [confirmPending, setConfirmPending] = useState(false);

  // Sync default-checked L1 items whenever a fresh snapshot arrives (L2 & L3 NEVER auto-checked!)
  useEffect(() => {
    if (!snapshot) return;
    setCheckedPids(
      new Set(
        snapshot.items
          .filter((it) => normalizeZombieTier(it.tier) === "L1")
          .map((it) => it.pid),
      ),
    );
    setConfirmPending(false);
  }, [snapshot]);

  const partitioned = useMemo(() => {
    const items = snapshot?.items ?? [];
    return {
      L1: items.filter((i) => normalizeZombieTier(i.tier) === "L1"),
      L2: items.filter((i) => normalizeZombieTier(i.tier) === "L2"),
      L3: items.filter((i) => normalizeZombieTier(i.tier) === "L3"),
    };
  }, [snapshot]);

  const visibleItems = partitioned[tierTab];

  const selectedItems = useMemo(() => {
    return (snapshot?.items ?? []).filter(
      (i) =>
        normalizeZombieTier(i.tier) !== "L3" && checkedPids.has(i.pid),
    );
  }, [snapshot, checkedPids]);

  const selectedBytes = selectedItems.reduce(
    (sum, i) => sum + (i.tree_rss_bytes || i.rss_bytes),
    0,
  );

  const togglePid = (pid: number) => {
    setConfirmPending(false);
    setCheckedPids((prev) => {
      const next = new Set(prev);
      if (next.has(pid)) next.delete(pid);
      else next.add(pid);
      return next;
    });
  };

  const toggleExpand = (pid: number) => {
    setExpandedPids((prev) => {
      const next = new Set(prev);
      if (next.has(pid)) next.delete(pid);
      else next.add(pid);
      return next;
    });
  };

  const handleConfirmKill = () => {
    if (selectedItems.length === 0 || killing) return;
    const targets: ZombieKillTarget[] = selectedItems.map((it) => ({
      pid: it.pid,
      expected_creation_ft: it.creation_ft,
      expected_exe_name: it.exe_name,
      kill_tree: true,
    }));
    setConfirmPending(false);
    onKillTargets(targets);
  };

  const totalZombies = partitioned.L1.length + partitioned.L2.length;
  const okOutcomes = lastOutcomes.filter((o) => o.killed);
  const freedOutcomeBytes = okOutcomes.reduce(
    (s, o) => s + o.reclaimed_rss_bytes,
    0,
  );

  return (
    <section
      aria-label={t("zombie.title")}
      data-zombie-hunter="true"
      className="space-y-3 pb-5"
      style={{ borderBottom: "1px solid var(--hairline)" }}
    >
      {/* Header Row */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <Skull
              className="h-3.5 w-3.5 shrink-0"
              style={{
                color:
                  partitioned.L1.length > 0
                    ? "var(--danger-text)"
                    : "var(--safe-text)",
              }}
              aria-hidden="true"
            />
            <h2 className="text-[13px] font-semibold tracking-tight">
              {t("zombie.title")}
            </h2>
            {snapshot ? (
              <span
                className="text-[11px] tabular-nums"
                style={{ color: "var(--muted)" }}
              >
                {snapshot.scan_duration_ms}ms
              </span>
            ) : null}
          </div>
          <p className="mt-0.5 text-[11.5px]" style={{ color: "var(--muted)" }}>
            {t("zombie.subtitle")}
          </p>
        </div>

        <div className="flex shrink-0 items-center gap-1.5">
          {onOpenReceipt && (okOutcomes.length > 0 || totalZombies > 0) ? (
            <button
              type="button"
              onClick={onOpenReceipt}
              className="flex h-7 items-center gap-1.5 px-2.5 text-[11.5px] transition-colors hover:bg-[var(--hover)]"
              style={{
                border: "1px solid var(--hairline-strong)",
                color: "var(--ink)",
              }}
            >
              <Share2 className="h-3 w-3" aria-hidden="true" />
              <span>{t("common.shareReceipt")}</span>
            </button>
          ) : null}

          <button
            type="button"
            disabled={scanning}
            onClick={onScan}
            className="flex h-7 items-center gap-1.5 px-2.5 text-[11.5px] transition-colors hover:bg-[var(--hover)] disabled:opacity-45"
            style={{
              border: "1px solid var(--hairline-strong)",
              color: "var(--ink)",
            }}
          >
            <RefreshCw
              className={`h-3 w-3 ${scanning ? "animate-spin" : ""}`}
              aria-hidden="true"
            />
            <span>{scanning ? t("zombie.scanning") : t("zombie.scanBtn")}</span>
          </button>
        </div>
      </div>

      {/* Termination Receipt Banner */}
      {lastOutcomes.length > 0 ? (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-[12px]"
          style={{
            backgroundColor:
              okOutcomes.length === lastOutcomes.length
                ? "var(--safe-bg)"
                : "var(--review-bg)",
            color:
              okOutcomes.length === lastOutcomes.length
                ? "var(--safe-text)"
                : "var(--review-text)",
          }}
        >
          <span className="flex items-center gap-1.5 font-medium tabular-nums">
            <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>
              {t("zombie.killedReceipt", {
                ok: okOutcomes.length,
                total: lastOutcomes.length,
                size: formatBytes(freedOutcomeBytes),
              })}
            </span>
          </span>
          {onOpenReceipt ? (
            <button
              type="button"
              onClick={onOpenReceipt}
              className="text-[11.5px] font-medium underline"
            >
              {t("common.shareReceipt")}
            </button>
          ) : null}
        </div>
      ) : null}

      {/* Clean Single-Line Strip or Full Interactive Hunter */}
      {!snapshot && scanning ? (
        <div
          className="flex items-center gap-2 py-3 text-[12px]"
          style={{ color: "var(--muted)" }}
        >
          <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
          <span>{t("zombie.scanning")}</span>
        </div>
      ) : !snapshot || snapshot.items.length === 0 ? (
        <div
          className="flex items-center gap-2 px-3 py-2 text-[12px]"
          style={{
            backgroundColor: "var(--safe-bg)",
            color: "var(--safe-text)",
          }}
        >
          <ShieldCheck className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>{t("zombie.cleanState")}</span>
        </div>
      ) : (
        <div className="space-y-3">
          {/* Summary + Primary Terminate Action Strip */}
          <div
            className="flex flex-wrap items-center justify-between gap-2 px-3 py-2"
            style={{
              backgroundColor: "var(--bg)",
              border: "1px solid var(--hairline)",
            }}
          >
            <div className="min-w-0 text-[12px] tabular-nums">
              <span className="font-medium" style={{ color: "var(--ink)" }}>
                {t("zombie.summary", {
                  l1: partitioned.L1.length,
                  size: formatBytes(snapshot.confirmed_reclaimable_rss_bytes),
                  ports:
                    snapshot.reclaimable_ports.length > 0
                      ? ` · ${snapshot.reclaimable_ports.map((p) => `:${p}`).join(", ")}`
                      : "",
                  l2: partitioned.L2.length,
                })}
              </span>
              <div
                className="mt-0.5 text-[11px]"
                style={{ color: "var(--muted)" }}
              >
                {t("zombie.manualGuard")}
              </div>
            </div>

            {selectedItems.length > 0 && !confirmPending ? (
              <button
                type="button"
                disabled={killing}
                onClick={() => setConfirmPending(true)}
                className="atlas-btn-primary flex h-7 shrink-0 items-center gap-1.5 px-3 text-[11.5px] font-medium tabular-nums"
              >
                {killing ? (
                  <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
                ) : (
                  <Skull className="h-3 w-3" aria-hidden="true" />
                )}
                <span>
                  {t("zombie.terminateBtn", {
                    count: selectedItems.length,
                    size: formatBytes(selectedBytes),
                  })}
                </span>
              </button>
            ) : null}
          </div>

          {/* Explicit Human Confirmation Bar (Zero Silent Auto-Kill!) */}
          {confirmPending ? (
            <div
              role="alert"
              className="flex flex-wrap items-center justify-between gap-3 px-3 py-2.5 text-[12px]"
              style={{
                backgroundColor: "var(--danger-bg)",
                border: "1px solid var(--danger-text)",
              }}
            >
              <div className="flex min-w-0 flex-1 items-start gap-2">
                <AlertTriangle
                  className="mt-0.5 h-4 w-4 shrink-0"
                  style={{ color: "var(--danger-text)" }}
                  aria-hidden="true"
                />
                <span style={{ color: "var(--ink)" }}>
                  {t("zombie.confirmBanner", {
                    count: selectedItems.length,
                    size: formatBytes(selectedBytes),
                  })}
                </span>
              </div>
              <div className="flex shrink-0 items-center gap-2">
                <button
                  type="button"
                  onClick={() => setConfirmPending(false)}
                  className="h-7 px-2.5 text-[11.5px] hover:bg-[var(--hover)]"
                  style={{
                    border: "1px solid var(--hairline-strong)",
                    color: "var(--ink)",
                  }}
                >
                  {t("common.cancel")}
                </button>
                <button
                  type="button"
                  disabled={killing}
                  onClick={handleConfirmKill}
                  className="h-7 px-3 text-[11.5px] font-medium text-white disabled:opacity-45"
                  style={{ backgroundColor: "var(--danger-solid)" }}
                >
                  {killing
                    ? t("zombie.terminating")
                    : t("zombie.confirmTerminate")}
                </button>
              </div>
            </div>
          ) : null}

          {/* Tier Tabs: L1 Confirmed | L2 Review | L3 Observe */}
          <div
            role="tablist"
            aria-label={t("zombie.title")}
            className="atlas-tablist select-none"
          >
            {(
              [
                {
                  id: "L1",
                  label: t("zombie.tab.l1", { count: partitioned.L1.length }),
                },
                {
                  id: "L2",
                  label: t("zombie.tab.l2", { count: partitioned.L2.length }),
                },
                {
                  id: "L3",
                  label: t("zombie.tab.l3", { count: partitioned.L3.length }),
                },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={tierTab === tab.id}
                onClick={() => setTierTab(tab.id)}
                className="atlas-tab"
              >
                {tab.label}
              </button>
            ))}
          </div>

          {/* Flat 1px Process Rows */}
          {visibleItems.length === 0 ? (
            <div
              className="py-4 text-center text-[12px]"
              style={{ color: "var(--muted)" }}
            >
              {t("zombie.noTierItems")}
            </div>
          ) : (
            <div>
              {visibleItems.map((item) => {
                const normTier = normalizeZombieTier(item.tier);
                const disabled = normTier === "L3" || item.killable === false;
                const checked = !disabled && checkedPids.has(item.pid);
                const expanded = expandedPids.has(item.pid);
                const reasonText = isZh
                  ? item.reason_zh || item.reason_en
                  : item.reason_en || item.reason_zh;
                const displayTitle = item.mcp_server_name || item.exe_name;
                const projectLabel = item.matched_project_path
                  ? item.matched_project_path
                      .split(/[\\/]/)
                      .filter(Boolean)
                      .pop() ?? null
                  : null;
                const rssTotal = item.tree_rss_bytes || item.rss_bytes;

                return (
                  <div
                    key={`${item.pid}:${item.creation_ft}`}
                    className="group px-2 py-2.5 transition-colors hover:bg-[var(--hover)]"
                    style={{ borderBottom: "1px solid var(--hairline)" }}
                  >
                    <div className="flex items-start gap-2.5">
                      <input
                        type="checkbox"
                        disabled={disabled}
                        checked={checked}
                        onChange={() => togglePid(item.pid)}
                        aria-label={`${displayTitle} (PID ${item.pid})`}
                        className="atlas-row-checkbox mt-0.5 shrink-0"
                      />

                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-mono-code text-[12.5px] font-semibold">
                            {displayTitle}
                          </span>
                          <span
                            className="px-1.5 py-0.5 text-[10.5px] font-medium"
                            style={{
                              backgroundColor:
                                normTier === "L1"
                                  ? "var(--danger-bg)"
                                  : normTier === "L2"
                                    ? "var(--review-bg)"
                                    : "var(--selected)",
                              color:
                                normTier === "L1"
                                  ? "var(--danger-text)"
                                  : normTier === "L2"
                                    ? "var(--review-text)"
                                    : "var(--muted)",
                            }}
                          >
                            {normTier === "L1"
                              ? t("zombie.tier.l1")
                              : normTier === "L2"
                                ? t("zombie.tier.l2")
                                : t("zombie.tier.l3")}
                          </span>
                          <span
                            className="text-[11px]"
                            style={{ color: "var(--muted)" }}
                          >
                            {item.host_client || t("zombie.hostUnknown")}
                            {projectLabel ? ` / ${projectLabel}` : ""}
                          </span>
                          <span
                            className="font-mono-code text-[11px] tabular-nums"
                            style={{ color: "var(--muted)" }}
                          >
                            PID {item.pid}
                          </span>
                          {item.descendant_pids.length > 0 ? (
                            <span
                              className="px-1 text-[10.5px] tabular-nums"
                              style={{
                                backgroundColor: "var(--bg)",
                                color: "var(--muted)",
                              }}
                            >
                              {t("zombie.children", {
                                count: item.descendant_pids.length,
                              })}
                            </span>
                          ) : null}
                          {item.listening_ports.map((port) => (
                            <span
                              key={port}
                              className="font-mono-code px-1 text-[10.5px] tabular-nums"
                              style={{
                                backgroundColor: "var(--accent-tint)",
                                color: "var(--accent-text)",
                              }}
                            >
                              :{port}
                            </span>
                          ))}
                        </div>

                        <div
                          className="mt-1 text-[11.5px] leading-snug"
                          style={{ color: "var(--muted)" }}
                        >
                          {reasonText}
                        </div>

                        <div
                          className="mt-1 flex flex-wrap items-center gap-3 text-[11px] tabular-nums"
                          style={{ color: "var(--muted)" }}
                        >
                          <span>
                            {t("zombie.uptime", {
                              dur: formatDurationSeconds(
                                item.uptime_seconds,
                                locale,
                              ),
                            })}
                          </span>
                          <span className="inline-flex items-center gap-1">
                            <Cpu className="h-3 w-3" aria-hidden="true" />
                            {t("zombie.handles", { count: item.handle_count })}
                          </span>
                          <button
                            type="button"
                            onClick={() => toggleExpand(item.pid)}
                            className="inline-flex items-center gap-0.5 hover:underline"
                            style={{ color: "var(--accent-text)" }}
                          >
                            {expanded ? (
                              <ChevronDown
                                className="h-3 w-3"
                                aria-hidden="true"
                              />
                            ) : (
                              <ChevronRight
                                className="h-3 w-3"
                                aria-hidden="true"
                              />
                            )}
                            <span>{t("zombie.cmdlineRedacted")}</span>
                          </button>
                        </div>

                        {expanded ? (
                          <div
                            className="mt-2 space-y-1.5 p-2 text-[11px]"
                            style={{
                              backgroundColor: "var(--bg)",
                              border: "1px solid var(--hairline)",
                            }}
                          >
                            <div className="flex items-start gap-1.5">
                              <Terminal
                                className="mt-0.5 h-3 w-3 shrink-0"
                                style={{ color: "var(--muted)" }}
                                aria-hidden="true"
                              />
                              <code className="font-mono-code break-all">
                                {item.cmdline_redacted}
                              </code>
                            </div>
                            {item.evidence_tags.length > 0 ? (
                              <div className="flex flex-wrap gap-1 pt-0.5">
                                {item.evidence_tags.map((ev) => (
                                  <span
                                    key={ev}
                                    className="font-mono-code px-1.5 py-0.5 text-[10px]"
                                    style={{
                                      backgroundColor: "var(--surface)",
                                      border: "1px solid var(--hairline)",
                                      color: "var(--muted)",
                                    }}
                                  >
                                    {ev}
                                  </span>
                                ))}
                              </div>
                            ) : null}
                          </div>
                        ) : null}
                      </div>

                      <div className="flex shrink-0 items-center gap-1.5">
                        <span
                          className="w-16 text-right text-[12.5px] font-medium tabular-nums"
                          style={{
                            color:
                              normTier === "L1"
                                ? "var(--danger-text)"
                                : "var(--ink)",
                          }}
                        >
                          {formatBytes(rssTotal)}
                        </span>
                        <button
                          type="button"
                          onClick={() => onAskAiZombie(item)}
                          title={t("common.askAi")}
                          aria-label={`${t("common.askAi")} ${displayTitle}`}
                          className="flex h-6 w-6 items-center justify-center opacity-0 transition-opacity group-hover:opacity-100 focus-visible:opacity-100 hover:bg-[var(--selected)]"
                          style={{ color: "var(--accent-text)" }}
                        >
                          <MessageCircleQuestion
                            className="h-3.5 w-3.5"
                            aria-hidden="true"
                          />
                        </button>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}
    </section>
  );
}
