import { useState } from "react";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Database,
  FolderOpen,
  HardDrive,
  Loader2,
  Lock,
  ShieldCheck,
  Sparkles,
  Trash2,
} from "lucide-react";
import { useI18n } from "../i18n";
import type {
  AiStorageSnapshot,
  DeepCleanItem,
  VscdbAuditItem,
  VscdbCompactOutcome,
} from "../types/atlas";
import { formatBytes } from "../utils/format";

interface AiStorageClinicPaneProps {
  snapshot: AiStorageSnapshot | null;
  scanning: boolean;
  compactingDbPath: string | null;
  lastCompactOutcome: VscdbCompactOutcome | null;
  onRescan: () => void;
  onCompactVscdb: (dbPath: string, tempDir: string | null) => void;
  onPickTempDir: (dbPath: string) => Promise<string | null>;
  onOpenPath: (path: string) => void;
  onCleanPaths: (items: DeepCleanItem[]) => void;
  onNotify: (tone: "info" | "ok" | "err", msg: string) => void;
}

export function AiStorageClinicPane({
  snapshot,
  scanning,
  compactingDbPath,
  lastCompactOutcome,
  onRescan,
  onCompactVscdb,
  onPickTempDir,
  onOpenPath,
  onCleanPaths,
  onNotify,
}: AiStorageClinicPaneProps) {
  const { isZh, t } = useI18n();
  const [tempDirByDb, setTempDirByDb] = useState<Record<string, string>>({});
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const copyScript = async (key: string, kindLabel: string, script: string) => {
    try {
      await navigator.clipboard.writeText(script);
      setCopiedKey(key);
      onNotify("ok", t("aiStorage.wsl.scriptCopied", { kind: kindLabel }));
      window.setTimeout(() => {
        setCopiedKey((prev) => (prev === key ? null : prev));
      }, 1800);
    } catch {
      onNotify("err", "Clipboard write failed");
    }
  };

  const makeCleanItemsFromPaths = (
    prefix: string,
    group: string,
    title: string,
    paths: string[],
    bytes: number,
    tier: "safe" | "review",
    actionKind: DeepCleanItem["action_kind"] = "delete_path",
  ): DeepCleanItem[] =>
    paths.map((p, idx) => ({
      id: `${prefix}:${idx}`,
      category: "ai_care",
      group,
      title: paths.length > 1 ? `${title} #${idx + 1}` : title,
      path: p,
      bytes: idx === 0 ? bytes : 0,
      file_count: 1,
      capped: false,
      tier,
      default_checked: tier === "safe",
      action_kind: actionKind,
      reason: title,
      risk_note: null,
      last_modified_s: Math.floor(Date.now() / 1000),
      stale_days: 0,
      is_stale_highlight: false,
      whitelisted: false,
    }));

  if (!snapshot && scanning) {
    return (
      <div
        className="flex h-48 flex-col items-center justify-center gap-2.5 text-[12.5px]"
        style={{ color: "var(--muted)" }}
      >
        <Loader2 className="h-5 w-5 animate-spin" aria-hidden="true" />
        <div>{t("aiStorage.scanning")}</div>
      </div>
    );
  }

  if (!snapshot) {
    return (
      <div
        className="flex h-48 flex-col items-center justify-center gap-3 text-[12.5px]"
        style={{ color: "var(--muted)" }}
      >
        <div>{t("aiStorage.subtitle")}</div>
        <button
          type="button"
          onClick={onRescan}
          className="atlas-btn-primary h-8 px-4 text-[12.5px] font-medium"
        >
          {t("clean.startScan")}
        </button>
      </div>
    );
  }

  return (
    <div
      className="mx-auto max-w-[780px] space-y-6"
      data-ai-storage-clinic="true"
    >
      {/* Top Clinic Header + 4-Metric Optical Strip */}
      <div className="space-y-3">
        <div>
          <h2 className="text-[13.5px] font-semibold tracking-tight">
            {t("aiStorage.title")}
          </h2>
          <p className="mt-0.5 text-[11.5px]" style={{ color: "var(--muted)" }}>
            {t("aiStorage.subtitle")}
          </p>
        </div>

        <div
          className="grid grid-cols-2 gap-4 py-3 sm:grid-cols-4"
          style={{
            borderTop: "1px solid var(--hairline)",
            borderBottom: "1px solid var(--hairline)",
          }}
        >
          <div>
            <div className="text-[11px]" style={{ color: "var(--muted)" }}>
              {t("aiStorage.totalFootprint")}
            </div>
            <div className="mt-0.5 text-[16px] font-semibold tabular-nums">
              {formatBytes(snapshot.total_bytes)}
            </div>
          </div>
          <div>
            <div className="text-[11px]" style={{ color: "var(--muted)" }}>
              {t("aiStorage.safeReclaimable")}
            </div>
            <div
              className="mt-0.5 text-[16px] font-semibold tabular-nums"
              style={{ color: "var(--safe-text)" }}
            >
              {formatBytes(snapshot.safe_reclaimable_bytes)}
            </div>
          </div>
          <div>
            <div className="text-[11px]" style={{ color: "var(--muted)" }}>
              {t("aiStorage.reviewReclaimable")}
            </div>
            <div
              className="mt-0.5 text-[16px] font-semibold tabular-nums"
              style={{ color: "var(--review-text)" }}
            >
              {formatBytes(snapshot.review_reclaimable_bytes)}
            </div>
          </div>
          <div>
            <div className="text-[11px]" style={{ color: "var(--muted)" }}>
              {t("aiStorage.vhdxTotal")}
            </div>
            <div className="mt-0.5 text-[16px] font-semibold tabular-nums">
              {formatBytes(snapshot.vhdx_total_bytes)}
            </div>
          </div>
        </div>
      </div>

      {/* 1. Cursor / VS Code state.vscdb Section (Lossless VACUUM INTO + Freelist Bar + Temp Dir) */}
      {snapshot.vscdb_ides.length > 0 ? (
        <section className="space-y-3" aria-label={t("aiStorage.vscdb.title")}>
          <div
            className="flex items-center justify-between pb-1.5"
            style={{ borderBottom: "1px solid var(--hairline)" }}
          >
            <div className="flex items-center gap-2">
              <Database
                className="h-3.5 w-3.5"
                style={{ color: "var(--accent-text)" }}
                aria-hidden="true"
              />
              <span className="text-[12.5px] font-semibold">
                {t("aiStorage.vscdb.title")}
              </span>
            </div>
            <span className="text-[11px]" style={{ color: "var(--muted)" }}>
              {t("aiStorage.vscdb.subtitle")}
            </span>
          </div>

          {lastCompactOutcome ? (
            <div
              role="status"
              className="flex items-start gap-2 px-3 py-2 text-[12px]"
              style={{
                backgroundColor: lastCompactOutcome.ok
                  ? "var(--safe-bg)"
                  : "var(--danger-bg)",
                color: lastCompactOutcome.ok
                  ? "var(--safe-text)"
                  : "var(--danger-text)",
              }}
            >
              {lastCompactOutcome.ok ? (
                <CheckCircle2
                  className="mt-0.5 h-3.5 w-3.5 shrink-0"
                  aria-hidden="true"
                />
              ) : (
                <AlertTriangle
                  className="mt-0.5 h-3.5 w-3.5 shrink-0"
                  aria-hidden="true"
                />
              )}
              <span>
                {isZh
                  ? lastCompactOutcome.message_zh
                  : lastCompactOutcome.message_en}
              </span>
            </div>
          ) : null}

          <div className="space-y-4">
            {snapshot.vscdb_ides.map((ide: VscdbAuditItem) => {
              const voidBytes = ide.freelist_bytes + ide.wal_bytes;
              const voidPct = Math.min(100, Math.max(0, ide.bloat_ratio_pct));
              const activePct = Math.max(0, 100 - voidPct);
              const isCompacting = compactingDbPath === ide.db_path;
              const tempDir = tempDirByDb[ide.db_path] ?? "";

              return (
                <div
                  key={ide.id}
                  className="space-y-2.5 p-3"
                  style={{
                    backgroundColor: "var(--bg)",
                    border: "1px solid var(--hairline)",
                  }}
                >
                  <div className="flex flex-wrap items-baseline justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="text-[13px] font-semibold">
                        {ide.ide_name} · state.vscdb
                      </span>
                      <span
                        className="px-1.5 py-0.5 text-[10.5px] font-medium tabular-nums"
                        style={{
                          backgroundColor:
                            voidPct >= 30
                              ? "var(--review-bg)"
                              : "var(--selected)",
                          color:
                            voidPct >= 30
                              ? "var(--review-text)"
                              : "var(--muted)",
                        }}
                      >
                        {t("aiStorage.vscdb.freelistVoid")}: {voidPct}%
                      </span>
                    </div>
                    <div className="flex items-center gap-3 text-[12px] tabular-nums">
                      <span style={{ color: "var(--muted)" }}>
                        {t("aiStorage.vscdb.totalSize")}{" "}
                        <strong style={{ color: "var(--ink)" }}>
                          {formatBytes(ide.total_bytes)}
                        </strong>
                      </span>
                      <span
                        className="font-medium"
                        style={{ color: "var(--safe-text)" }}
                      >
                        +{formatBytes(voidBytes)}
                      </span>
                    </div>
                  </div>

                  {/* Freelist Void Proportion Bar (0px sharp) */}
                  <div className="space-y-1">
                    <div
                      className="flex h-2 w-full overflow-hidden"
                      style={{ backgroundColor: "var(--surface)" }}
                    >
                      <div
                        style={{
                          width: `${activePct}%`,
                          backgroundColor: "var(--muted)",
                          opacity: 0.45,
                        }}
                      />
                      <div
                        style={{
                          width: `${voidPct}%`,
                          backgroundColor: "var(--accent)",
                        }}
                      />
                    </div>
                    <div
                      className="flex justify-between text-[11px] tabular-nums"
                      style={{ color: "var(--muted)" }}
                    >
                      <span>
                        {t("aiStorage.vscdb.activeData")}:{" "}
                        {formatBytes(Math.max(0, ide.total_bytes - voidBytes))}
                      </span>
                      <span style={{ color: "var(--accent-text)" }}>
                        Freelist {formatBytes(ide.freelist_bytes)} + WAL{" "}
                        {formatBytes(ide.wal_bytes)}
                      </span>
                    </div>
                  </div>

                  {/* Top KV Prefixes */}
                  {ide.top_prefixes.length > 0 ? (
                    <div className="flex flex-wrap gap-1.5 text-[11px]">
                      <span style={{ color: "var(--muted)" }}>
                        {t("aiStorage.vscdb.topPrefixes")}:
                      </span>
                      {ide.top_prefixes.map((kv) => (
                        <span
                          key={kv.prefix}
                          className="font-mono-code px-1.5 py-0.5 tabular-nums"
                          style={{
                            backgroundColor: "var(--surface)",
                            border: "1px solid var(--hairline)",
                            color: "var(--muted)",
                          }}
                        >
                          {kv.prefix} ({formatBytes(kv.bytes)})
                        </span>
                      ))}
                    </div>
                  ) : null}

                  {/* Residual .backup file quick action */}
                  {ide.backup_path && ide.backup_bytes > 0 ? (
                    <div
                      className="flex items-center justify-between gap-2 px-2.5 py-1.5 text-[11.5px]"
                      style={{
                        backgroundColor: "var(--surface)",
                        border: "1px solid var(--hairline)",
                      }}
                    >
                      <span className="truncate-cell">
                        {t("aiStorage.vscdb.backupFile")}:{" "}
                        <strong className="tabular-nums">
                          {formatBytes(ide.backup_bytes)}
                        </strong>
                      </span>
                      <button
                        type="button"
                        onClick={() =>
                          onCleanPaths(
                            makeCleanItemsFromPaths(
                              `vscdb-bak:${ide.id}`,
                              ide.ide_name,
                              `${ide.ide_name} state.vscdb.backup`,
                              [ide.backup_path!],
                              ide.backup_bytes,
                              "safe",
                            ),
                          )
                        }
                        className="flex h-6 shrink-0 items-center gap-1 px-2 text-[11px] font-medium hover:bg-[var(--hover)]"
                        style={{
                          border: "1px solid var(--hairline-strong)",
                          color: "var(--safe-text)",
                        }}
                      >
                        <Trash2 className="h-3 w-3" aria-hidden="true" />
                        <span>{t("aiStorage.vscdb.cleanBackup")}</span>
                      </button>
                    </div>
                  ) : null}

                  {/* Editor Running Guard or Temp Dir + Compact Action */}
                  {ide.editor_running ? (
                    <div
                      className="flex items-center gap-2 px-2.5 py-2 text-[11.5px]"
                      style={{
                        backgroundColor: "var(--review-bg)",
                        color: "var(--review-text)",
                      }}
                    >
                      <AlertTriangle
                        className="h-3.5 w-3.5 shrink-0"
                        aria-hidden="true"
                      />
                      <span>
                        {t("aiStorage.vscdb.editorRunning", {
                          ide: ide.ide_name,
                        })}
                      </span>
                    </div>
                  ) : (
                    <div className="flex flex-wrap items-end gap-2 pt-1">
                      <div className="min-w-[220px] flex-1">
                        <label
                          className="mb-1 block text-[11px]"
                          style={{ color: "var(--muted)" }}
                        >
                          {t("aiStorage.vscdb.tempDirLabel")}
                        </label>
                        <div className="flex gap-1">
                          <input
                            type="text"
                            value={tempDir}
                            onChange={(e) =>
                              setTempDirByDb((prev) => ({
                                ...prev,
                                [ide.db_path]: e.target.value,
                              }))
                            }
                            placeholder={t(
                              "aiStorage.vscdb.tempDirPlaceholder",
                            )}
                            className="font-mono-code h-7 flex-1 px-2 text-[11.5px]"
                            style={{
                              backgroundColor: "var(--surface)",
                              border: "1px solid var(--hairline-strong)",
                              color: "var(--ink)",
                            }}
                          />
                          <button
                            type="button"
                            onClick={async () => {
                              const picked = await onPickTempDir(ide.db_path);
                              if (picked) {
                                setTempDirByDb((prev) => ({
                                  ...prev,
                                  [ide.db_path]: picked,
                                }));
                              }
                            }}
                            className="flex h-7 items-center gap-1 px-2 text-[11.5px] hover:bg-[var(--hover)]"
                            style={{
                              border: "1px solid var(--hairline-strong)",
                              color: "var(--ink)",
                            }}
                          >
                            <FolderOpen
                              className="h-3 w-3"
                              aria-hidden="true"
                            />
                            <span>{t("aiStorage.vscdb.pickDir")}</span>
                          </button>
                        </div>
                      </div>

                      <button
                        type="button"
                        disabled={compactingDbPath !== null || voidBytes <= 0}
                        onClick={() =>
                          onCompactVscdb(ide.db_path, tempDir || null)
                        }
                        className="atlas-btn-primary flex h-7 shrink-0 items-center gap-1.5 px-3 text-[11.5px] font-medium"
                      >
                        {isCompacting ? (
                          <Loader2
                            className="h-3 w-3 animate-spin"
                            aria-hidden="true"
                          />
                        ) : (
                          <Sparkles className="h-3 w-3" aria-hidden="true" />
                        )}
                        <span>
                          {isCompacting
                            ? t("aiStorage.vscdb.compacting")
                            : t("aiStorage.vscdb.compactBtn")}
                        </span>
                      </button>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </section>
      ) : null}

      {/* 2. Ollama Models & Blob DAG */}
      {snapshot.ollama ? (
        <section className="space-y-2.5" aria-label={t("aiStorage.ollama.title")}>
          <div
            className="flex items-center justify-between pb-1.5"
            style={{ borderBottom: "1px solid var(--hairline)" }}
          >
            <span className="text-[12.5px] font-semibold">
              {t("aiStorage.ollama.title")}
            </span>
            <span className="text-[12px] font-medium tabular-nums">
              {formatBytes(snapshot.ollama.total_bytes)}
            </span>
          </div>

          <div
            className="flex items-center gap-2 px-3 py-1.5 text-[11.5px]"
            style={{
              backgroundColor: snapshot.ollama.dag_complete
                ? "var(--safe-bg)"
                : "var(--danger-bg)",
              color: snapshot.ollama.dag_complete
                ? "var(--safe-text)"
                : "var(--danger-text)",
            }}
          >
            {snapshot.ollama.dag_complete ? (
              <ShieldCheck className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            ) : (
              <AlertTriangle
                className="h-3.5 w-3.5 shrink-0"
                aria-hidden="true"
              />
            )}
            <span>
              {snapshot.ollama.dag_complete
                ? t("aiStorage.ollama.dagOk")
                : (isZh
                    ? snapshot.ollama.dag_warning_zh
                    : snapshot.ollama.dag_warning_en) ||
                  t("aiStorage.ollama.dagIncomplete")}
            </span>
          </div>

          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <div
              className="flex items-center justify-between gap-2 px-3 py-2 text-[12px]"
              style={{
                backgroundColor: "var(--bg)",
                border: "1px solid var(--hairline)",
              }}
            >
              <div>
                <div className="font-medium">
                  {t("aiStorage.ollama.partials")}
                </div>
                <div
                  className="text-[11px] tabular-nums"
                  style={{ color: "var(--safe-text)" }}
                >
                  {snapshot.ollama.partial_count} ·{" "}
                  {formatBytes(snapshot.ollama.partial_bytes)}
                </div>
              </div>
              {snapshot.ollama.partial_paths.length > 0 ? (
                <button
                  type="button"
                  onClick={() =>
                    onCleanPaths(
                      makeCleanItemsFromPaths(
                        "ollama-partial",
                        "Ollama",
                        "Ollama *-partial*",
                        snapshot.ollama!.partial_paths,
                        snapshot.ollama!.partial_bytes,
                        "safe",
                      ),
                    )
                  }
                  className="h-7 px-2.5 text-[11.5px] font-medium hover:bg-[var(--hover)]"
                  style={{
                    border: "1px solid var(--hairline-strong)",
                    color: "var(--safe-text)",
                  }}
                >
                  {t("aiStorage.ollama.cleanPartials")}
                </button>
              ) : null}
            </div>

            <div
              className="flex items-center justify-between gap-2 px-3 py-2 text-[12px]"
              style={{
                backgroundColor: "var(--bg)",
                border: "1px solid var(--hairline)",
              }}
            >
              <div>
                <div className="font-medium">
                  {t("aiStorage.ollama.orphans")}
                </div>
                <div
                  className="text-[11px] tabular-nums"
                  style={{ color: "var(--safe-text)" }}
                >
                  {snapshot.ollama.orphan_count} ·{" "}
                  {formatBytes(snapshot.ollama.orphan_bytes)}
                </div>
              </div>
              {snapshot.ollama.dag_complete &&
              snapshot.ollama.orphan_paths.length > 0 ? (
                <button
                  type="button"
                  onClick={() =>
                    onCleanPaths(
                      makeCleanItemsFromPaths(
                        "ollama-orphan",
                        "Ollama",
                        "Ollama orphan blob",
                        snapshot.ollama!.orphan_paths,
                        snapshot.ollama!.orphan_bytes,
                        "safe",
                      ),
                    )
                  }
                  className="h-7 px-2.5 text-[11.5px] font-medium hover:bg-[var(--hover)]"
                  style={{
                    border: "1px solid var(--hairline-strong)",
                    color: "var(--safe-text)",
                  }}
                >
                  {t("aiStorage.ollama.cleanOrphans")}
                </button>
              ) : null}
            </div>
          </div>

          {snapshot.ollama.models.length > 0 ? (
            <div>
              {snapshot.ollama.models.map((m) => (
                <div
                  key={`${m.name}:${m.tag}`}
                  className="flex items-center justify-between gap-2 px-2 py-1.5 text-[12px]"
                  style={{ borderBottom: "1px solid var(--hairline)" }}
                >
                  <span className="truncate-cell font-mono-code font-medium">
                    {m.name}:{m.tag}
                  </span>
                  <div className="flex shrink-0 items-center gap-3 text-[11px] tabular-nums">
                    <span style={{ color: "var(--muted)" }}>
                      {t("aiStorage.ollama.exclusive", {
                        size: formatBytes(m.exclusive_bytes),
                      })}
                    </span>
                    {m.shared_bytes > 0 ? (
                      <span style={{ color: "var(--muted)" }}>
                        {t("aiStorage.ollama.shared", {
                          size: formatBytes(m.shared_bytes),
                        })}
                      </span>
                    ) : null}
                    <span className="w-16 text-right font-medium">
                      {formatBytes(m.total_bytes)}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          ) : null}
        </section>
      ) : null}

      {/* 3. Hugging Face Hub + Xet (with RED Windows 2× Symlink Degradation Alert) */}
      {snapshot.huggingface ? (
        <section className="space-y-2.5" aria-label={t("aiStorage.hf.title")}>
          <div
            className="flex items-center justify-between pb-1.5"
            style={{ borderBottom: "1px solid var(--hairline)" }}
          >
            <span className="text-[12.5px] font-semibold">
              {t("aiStorage.hf.title")}
            </span>
            <span className="text-[12px] font-medium tabular-nums">
              {formatBytes(snapshot.huggingface.total_bytes)}
            </span>
          </div>

          {snapshot.huggingface.symlink_degraded ? (
            <div
              role="alert"
              className="flex items-start gap-2.5 p-3 text-[12px]"
              style={{
                backgroundColor: "var(--danger-bg)",
                border: "1px solid var(--danger-text)",
              }}
            >
              <AlertTriangle
                className="mt-0.5 h-4 w-4 shrink-0"
                style={{ color: "var(--danger-text)" }}
                aria-hidden="true"
              />
              <div className="space-y-0.5">
                <div
                  className="font-semibold"
                  style={{ color: "var(--danger-text)" }}
                >
                  {t("aiStorage.hf.symlinkAlertTitle", {
                    size: formatBytes(
                      snapshot.huggingface.symlink_duplicate_bytes,
                    ),
                  })}
                </div>
                <div
                  className="text-[11.5px] leading-relaxed"
                  style={{ color: "var(--ink)" }}
                >
                  {t("aiStorage.hf.symlinkAlertBody")}
                </div>
              </div>
            </div>
          ) : null}

          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <div
              className="flex items-center justify-between gap-2 px-3 py-2 text-[12px]"
              style={{
                backgroundColor: "var(--bg)",
                border: "1px solid var(--hairline)",
              }}
            >
              <div>
                <div className="font-medium">
                  {t("aiStorage.hf.incomplete")}
                </div>
                <div
                  className="text-[11px] tabular-nums"
                  style={{ color: "var(--safe-text)" }}
                >
                  {snapshot.huggingface.incomplete_count} ·{" "}
                  {formatBytes(snapshot.huggingface.incomplete_bytes)}
                </div>
              </div>
              {snapshot.huggingface.incomplete_paths.length > 0 ? (
                <button
                  type="button"
                  onClick={() =>
                    onCleanPaths(
                      makeCleanItemsFromPaths(
                        "hf-incomplete",
                        "Hugging Face",
                        "HF *.incomplete",
                        snapshot.huggingface!.incomplete_paths,
                        snapshot.huggingface!.incomplete_bytes,
                        "safe",
                      ),
                    )
                  }
                  className="h-7 px-2.5 text-[11.5px] font-medium hover:bg-[var(--hover)]"
                  style={{
                    border: "1px solid var(--hairline-strong)",
                    color: "var(--safe-text)",
                  }}
                >
                  {t("aiStorage.hf.cleanIncomplete")}
                </button>
              ) : null}
            </div>

            <div
              className="flex items-center justify-between gap-2 px-3 py-2 text-[12px]"
              style={{
                backgroundColor: "var(--bg)",
                border: "1px solid var(--hairline)",
              }}
            >
              <div>
                <div className="font-medium">{t("aiStorage.hf.xetCache")}</div>
                <div
                  className="text-[11px] tabular-nums"
                  style={{ color: "var(--review-text)" }}
                >
                  {formatBytes(snapshot.huggingface.xet_bytes)}
                </div>
              </div>
              {snapshot.huggingface.xet_path ? (
                <button
                  type="button"
                  onClick={() => onOpenPath(snapshot.huggingface!.xet_path!)}
                  className="flex h-7 items-center gap-1 px-2 text-[11.5px] hover:bg-[var(--hover)]"
                  style={{
                    border: "1px solid var(--hairline-strong)",
                    color: "var(--ink)",
                  }}
                >
                  <FolderOpen className="h-3 w-3" aria-hidden="true" />
                  <span>{t("common.openFolder")}</span>
                </button>
              ) : null}
            </div>
          </div>
        </section>
      ) : null}

      {/* 4. Cline / Roo Shadow Git + Chrome Gemini Nano + LM Studio */}
      {snapshot.shadow_git.length > 0 ||
      snapshot.gemini_nano.length > 0 ||
      snapshot.lmstudio ? (
        <section className="space-y-2.5">
          {snapshot.shadow_git.length > 0 ? (
            <div className="space-y-1">
              <div
                className="pb-1.5 text-[12.5px] font-semibold"
                style={{ borderBottom: "1px solid var(--hairline)" }}
              >
                {t("aiStorage.shadowGit.title")}
              </div>
              {snapshot.shadow_git.map((sg) => (
                <div
                  key={sg.id}
                  className="flex items-center justify-between gap-2 px-2 py-2 text-[12px]"
                  style={{ borderBottom: "1px solid var(--hairline)" }}
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="font-medium">{sg.client}</span>
                      <span
                        className="text-[11px] tabular-nums"
                        style={{ color: "var(--muted)" }}
                      >
                        {t("aiStorage.shadowGit.tasksMeta", {
                          tasks: sg.task_count,
                          days: sg.stale_days,
                        })}
                      </span>
                    </div>
                    <div
                      className="truncate-cell font-mono-code text-[11px]"
                      style={{ color: "var(--muted)" }}
                      title={sg.path}
                    >
                      {sg.path}
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    <span
                      className="font-medium tabular-nums"
                      style={{ color: "var(--review-text)" }}
                    >
                      {formatBytes(sg.bytes)}
                    </span>
                    <button
                      type="button"
                      onClick={() => onOpenPath(sg.path)}
                      className="flex h-6 w-6 items-center justify-center hover:bg-[var(--hover)]"
                      style={{ color: "var(--muted)" }}
                      title={t("common.openFolder")}
                    >
                      <FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        onCleanPaths(
                          makeCleanItemsFromPaths(
                            sg.id,
                            sg.client,
                            `${sg.client} Shadow Git tasks`,
                            [sg.path],
                            sg.bytes,
                            "review",
                            "delete_dir_contents",
                          ),
                        )
                      }
                      className="h-6 px-2 text-[11px] hover:bg-[var(--hover)]"
                      style={{
                        border: "1px solid var(--hairline-strong)",
                        color: "var(--review-text)",
                      }}
                    >
                      {t("aiStorage.shadowGit.cleanBtn")}
                    </button>
                  </div>
                </div>
              ))}
            </div>
          ) : null}

          {snapshot.gemini_nano.length > 0 ? (
            <div className="space-y-1 pt-2">
              <div
                className="pb-1.5 text-[12.5px] font-semibold"
                style={{ borderBottom: "1px solid var(--hairline)" }}
              >
                {t("aiStorage.geminiNano.title")}
              </div>
              {snapshot.gemini_nano.map((gn) => (
                <div
                  key={gn.id}
                  className="flex items-center justify-between gap-2 px-2 py-2 text-[12px]"
                  style={{ borderBottom: "1px solid var(--hairline)" }}
                >
                  <div className="min-w-0 flex-1">
                    <div className="font-medium">{gn.browser}</div>
                    <div
                      className="truncate-cell font-mono-code text-[11px]"
                      style={{ color: "var(--muted)" }}
                      title={gn.path}
                    >
                      {gn.path}
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    <span className="font-medium tabular-nums">
                      {formatBytes(gn.bytes)}
                    </span>
                    <button
                      type="button"
                      onClick={() => onOpenPath(gn.path)}
                      className="flex h-6 w-6 items-center justify-center hover:bg-[var(--hover)]"
                      style={{ color: "var(--muted)" }}
                      title={t("common.openFolder")}
                    >
                      <FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          ) : null}

          {snapshot.lmstudio ? (
            <div
              className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-[12px]"
              style={{
                backgroundColor: "var(--bg)",
                border: "1px solid var(--hairline)",
              }}
            >
              <div>
                <div className="font-medium">
                  {t("aiStorage.lmstudio.title")} ·{" "}
                  <span className="tabular-nums">
                    {formatBytes(snapshot.lmstudio.models_bytes)}
                  </span>
                </div>
                <div
                  className="mt-0.5 flex items-center gap-1 text-[11px]"
                  style={{ color: "var(--safe-text)" }}
                >
                  <Lock className="h-3 w-3 shrink-0" aria-hidden="true" />
                  <span>
                    {t("aiStorage.lmstudio.backendsProtected", {
                      size: formatBytes(
                        snapshot.lmstudio.backends_protected_bytes,
                      ),
                    })}
                  </span>
                </div>
              </div>
              <button
                type="button"
                onClick={() => onOpenPath(snapshot.lmstudio!.root_path)}
                className="flex h-7 items-center gap-1 px-2 text-[11.5px] hover:bg-[var(--hover)]"
                style={{
                  border: "1px solid var(--hairline-strong)",
                  color: "var(--ink)",
                }}
              >
                <FolderOpen className="h-3 w-3" aria-hidden="true" />
                <span>{t("common.openFolder")}</span>
              </button>
            </div>
          ) : null}
        </section>
      ) : null}

      {/* 5. WSL2 & Docker VHDX Virtual Disks (Hard-protected + Home/Pro Copyable Shrink Scripts) */}
      {snapshot.wsl_vhdx.length > 0 ? (
        <section className="space-y-2.5" aria-label={t("aiStorage.wsl.title")}>
          <div
            className="flex flex-wrap items-center justify-between gap-2 pb-1.5"
            style={{ borderBottom: "1px solid var(--hairline)" }}
          >
            <span className="flex items-center gap-2 text-[12.5px] font-semibold">
              <HardDrive className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t("aiStorage.wsl.title")}</span>
            </span>
            <span
              className="flex items-center gap-1 text-[11px]"
              style={{ color: "var(--muted)" }}
            >
              <Lock className="h-3 w-3" aria-hidden="true" />
              <span>{t("aiStorage.wsl.redlineNote")}</span>
            </span>
          </div>

          <div className="space-y-2">
            {snapshot.wsl_vhdx.map((v) => (
              <div
                key={v.id}
                className="space-y-2 p-3 text-[12px]"
                style={{
                  backgroundColor: "var(--bg)",
                  border: "1px solid var(--hairline)",
                }}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="font-semibold">{v.distro_name}</span>
                    <span
                      className="px-1.5 py-0.5 text-[10.5px]"
                      style={{
                        backgroundColor: v.is_running
                          ? "var(--safe-bg)"
                          : "var(--selected)",
                        color: v.is_running
                          ? "var(--safe-text)"
                          : "var(--muted)",
                      }}
                    >
                      {v.is_running
                        ? t("aiStorage.wsl.running")
                        : t("aiStorage.wsl.stopped")}
                    </span>
                    {v.sparse_enabled ? (
                      <span
                        className="px-1.5 py-0.5 text-[10.5px]"
                        style={{
                          backgroundColor: "var(--review-bg)",
                          color: "var(--review-text)",
                        }}
                      >
                        {t("aiStorage.wsl.sparse")}
                      </span>
                    ) : null}
                  </div>
                  <span className="text-[13px] font-semibold tabular-nums">
                    {formatBytes(v.host_bytes)}
                  </span>
                </div>

                <div
                  className="truncate-cell font-mono-code text-[11px]"
                  style={{ color: "var(--muted)" }}
                  title={v.vhdx_path}
                >
                  {v.vhdx_path}
                </div>

                <div className="flex flex-wrap items-center gap-2 pt-0.5">
                  <button
                    type="button"
                    onClick={() =>
                      void copyScript(
                        `${v.id}:home`,
                        "Windows Home (diskpart)",
                        v.home_script,
                      )
                    }
                    className="flex h-7 items-center gap-1.5 px-2.5 text-[11.5px] font-medium hover:bg-[var(--hover)]"
                    style={{
                      border: "1px solid var(--hairline-strong)",
                      color: "var(--ink)",
                    }}
                  >
                    {copiedKey === `${v.id}:home` ? (
                      <Check
                        className="h-3 w-3"
                        style={{ color: "var(--safe-text)" }}
                        aria-hidden="true"
                      />
                    ) : (
                      <Copy className="h-3 w-3" aria-hidden="true" />
                    )}
                    <span>{t("aiStorage.wsl.copyHome")}</span>
                  </button>

                  <button
                    type="button"
                    onClick={() =>
                      void copyScript(
                        `${v.id}:pro`,
                        "Windows Pro (Optimize-VHD)",
                        v.pro_script,
                      )
                    }
                    className="flex h-7 items-center gap-1.5 px-2.5 text-[11.5px] font-medium hover:bg-[var(--hover)]"
                    style={{
                      border: "1px solid var(--hairline-strong)",
                      color: "var(--ink)",
                    }}
                  >
                    {copiedKey === `${v.id}:pro` ? (
                      <Check
                        className="h-3 w-3"
                        style={{ color: "var(--safe-text)" }}
                        aria-hidden="true"
                      />
                    ) : (
                      <Copy className="h-3 w-3" aria-hidden="true" />
                    )}
                    <span>{t("aiStorage.wsl.copyPro")}</span>
                  </button>
                </div>
              </div>
            ))}
          </div>
        </section>
      ) : null}
    </div>
  );
}
