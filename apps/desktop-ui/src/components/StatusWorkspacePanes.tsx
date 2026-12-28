import { forwardRef, useEffect, useMemo, useState } from "react";
import {
  Activity,
  ArrowDown,
  ArrowUp,
  Cpu,
  HardDrive,
  MessageCircleQuestion,
  Network,
  RefreshCw,
  Square,
} from "lucide-react";
import { useI18n } from "../i18n";
import type {
  ListeningPortInfo,
  ProcessMetric,
  SystemStatusSnapshot,
  ZombieKillOutcome,
  ZombieKillTarget,
  ZombieProcessItem,
  ZombieScanSnapshot,
} from "../types/atlas";
import { formatBytes } from "../utils/format";
import type { UiChatTurn } from "./ChatPane";
import { RightAdvisorSection } from "./RightAdvisorSection";
import { WindowControls } from "./WindowControls";
import { ZombieHunterPanel } from "./ZombieHunterPanel";

interface StatusCenterPaneProps {
  snapshot: SystemStatusSnapshot | null;
  cpuHistory: number[];
  zombieSnap: ZombieScanSnapshot | null;
  zombieScanning: boolean;
  zombieKilling: boolean;
  zombieOutcomes: ZombieKillOutcome[];
  onRefresh: () => void;
  onScanZombies: () => void;
  onKillZombies: (targets: ZombieKillTarget[]) => void;
  onAskAiZombie: (item: ZombieProcessItem) => void;
  onOpenReceipt: () => void;
  onJumpAnalyzeDrive: (driveRoot: string) => void;
  onKillPid: (pid: number, creationFt: string, label: string) => void;
  onAskAiProcess: (proc: ProcessMetric) => void;
}

export function StatusCenterPane({
  snapshot,
  cpuHistory,
  zombieSnap,
  zombieScanning,
  zombieKilling,
  zombieOutcomes,
  onRefresh,
  onScanZombies,
  onKillZombies,
  onAskAiZombie,
  onOpenReceipt,
  onJumpAnalyzeDrive,
  onKillPid,
  onAskAiProcess,
}: StatusCenterPaneProps) {
  const { t } = useI18n();
  // Identity-bound confirmation key (`${pid}:${creation_ft}`) to defeat PID reuse (P1-01)!
  const [confirmKey, setConfirmKey] = useState<string | null>(null);

  useEffect(() => {
    if (!confirmKey || !snapshot) return;
    const stillMatches = snapshot.top_processes.some(
      (p) => `${p.pid}:${p.creation_ft}` === confirmKey,
    );
    if (!stillMatches) {
      setConfirmKey(null);
    }
  }, [snapshot, confirmKey]);

  const sparkPath = useMemo(() => {
    const pts =
      cpuHistory.length >= 2 ? cpuHistory : [0, snapshot?.cpu_usage_pct ?? 0];
    const w = 140;
    const h = 28;
    return pts
      .map((v, i) => {
        const x = (i / Math.max(1, pts.length - 1)) * w;
        const y = h - (Math.min(100, Math.max(0, v)) / 100) * (h - 4) - 2;
        return `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(" ");
  }, [cpuHistory, snapshot]);

  return (
    <section
      aria-label={t("runtime.aria")}
      className="atlas-pane flex min-w-0 flex-1 flex-col overflow-hidden"
      style={{ backgroundColor: "var(--surface)" }}
    >
      <header
        data-tauri-drag-region
        className="flex h-12 shrink-0 items-center justify-between gap-3 px-4 select-none"
        style={{ borderBottom: "1px solid var(--hairline)" }}
      >
        <div data-tauri-drag-region className="flex items-baseline gap-2.5">
          <h1
            data-tauri-drag-region
            className="text-[14px] font-semibold tracking-tight"
          >
            {t("runtime.title")}
          </h1>
          <span
            data-tauri-drag-region
            className="pane-hide-narrow text-[11.5px]"
            style={{ color: "var(--muted)" }}
          >
            {t("runtime.pollHint")}
          </span>
        </div>
        <div data-tauri-drag-region className="flex-1 self-stretch" />
        <button
          type="button"
          onClick={onRefresh}
          className="flex h-7 items-center gap-1.5 px-2.5 text-[12px] hover:bg-[var(--hover)]"
          style={{
            border: "1px solid var(--hairline-strong)",
            color: "var(--ink)",
          }}
        >
          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{t("runtime.refreshNow")}</span>
        </button>
      </header>

      <div className="atlas-scroll flex-1 overflow-y-auto px-5 py-4">
        <div className="mx-auto max-w-[760px] space-y-6">
          {/* v0.2 Hero Top Panel: Zombie MCP / Orphan Agent Hunter */}
          <ZombieHunterPanel
            snapshot={zombieSnap}
            scanning={zombieScanning}
            killing={zombieKilling}
            lastOutcomes={zombieOutcomes}
            onScan={onScanZombies}
            onKillTargets={onKillZombies}
            onAskAiZombie={onAskAiZombie}
            onOpenReceipt={onOpenReceipt}
          />

          {!snapshot ? (
            <div
              className="py-12 text-center text-[12.5px]"
              style={{ color: "var(--muted)" }}
            >
              {t("runtime.loading")}
            </div>
          ) : (
            <>
              {/* Key Vitals Strip (Flat 1px Hairline Grid, Zero Nested Boxes) */}
              <div
                className="grid grid-cols-3 gap-4 pb-5"
                style={{ borderBottom: "1px solid var(--hairline)" }}
              >
                {/* CPU */}
                <div className="space-y-1.5">
                  <div
                    className="flex items-center gap-1.5 text-[11.5px]"
                    style={{ color: "var(--muted)" }}
                  >
                    <Cpu className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{t("runtime.cpu", { cores: snapshot.cpu_cores })}</span>
                  </div>
                  <div className="flex items-end justify-between gap-2">
                    <span className="text-[22px] font-semibold leading-none tabular-nums">
                      {snapshot.cpu_usage_pct.toFixed(1)}%
                    </span>
                    <svg
                      viewBox="0 0 140 28"
                      className="h-7 w-28 shrink-0"
                      aria-hidden="true"
                    >
                      <path
                        d={sparkPath}
                        fill="none"
                        stroke="var(--accent)"
                        strokeWidth="1.6"
                      />
                    </svg>
                  </div>
                </div>

                {/* Memory */}
                <div className="space-y-1.5">
                  <div
                    className="flex items-center gap-1.5 text-[11.5px]"
                    style={{ color: "var(--muted)" }}
                  >
                    <Activity className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{t("runtime.memory")}</span>
                  </div>
                  <div className="text-[22px] font-semibold leading-none tabular-nums">
                    {snapshot.mem_load_pct}%
                  </div>
                  <div
                    className="h-1 w-full"
                    style={{ backgroundColor: "var(--hairline)" }}
                  >
                    <div
                      className="h-full"
                      style={{
                        width: `${Math.min(100, snapshot.mem_load_pct)}%`,
                        backgroundColor:
                          snapshot.mem_load_pct >= 85
                            ? "var(--danger-text)"
                            : "var(--accent)",
                      }}
                    />
                  </div>
                  <div
                    className="text-[11px] tabular-nums"
                    style={{ color: "var(--muted)" }}
                  >
                    {t("runtime.memUsed", {
                      used: formatBytes(snapshot.mem_used_bytes),
                      total: formatBytes(snapshot.mem_total_bytes),
                    })}
                  </div>
                </div>

                {/* Network */}
                <div className="space-y-1.5">
                  <div
                    className="flex items-center gap-1.5 text-[11.5px]"
                    style={{ color: "var(--muted)" }}
                  >
                    <Network className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{t("runtime.network")}</span>
                  </div>
                  <div className="space-y-1 pt-0.5 text-[13px] font-medium tabular-nums">
                    <div className="flex items-center gap-1.5">
                      <ArrowDown
                        className="h-3.5 w-3.5"
                        style={{ color: "var(--safe-text)" }}
                        aria-hidden="true"
                      />
                      <span>{formatBytes(snapshot.net_rx_bytes_per_s)}/s</span>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <ArrowUp
                        className="h-3.5 w-3.5"
                        style={{ color: "var(--accent-text)" }}
                        aria-hidden="true"
                      />
                      <span>{formatBytes(snapshot.net_tx_bytes_per_s)}/s</span>
                    </div>
                  </div>
                </div>
              </div>

              {/* Disks */}
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-[12px] font-semibold">
                    {t("runtime.disks")}
                  </span>
                  <span
                    className="text-[11px]"
                    style={{ color: "var(--muted)" }}
                  >
                    {t("runtime.disksHint")}
                  </span>
                </div>
                <div className="space-y-2">
                  {snapshot.drives.map((d) => {
                    const usedPct =
                      d.total_bytes > 0
                        ? Math.round((d.used_bytes / d.total_bytes) * 100)
                        : 0;
                    const freePct =
                      d.total_bytes > 0
                        ? Math.round((d.free_bytes / d.total_bytes) * 100)
                        : 0;
                    return (
                      <button
                        key={d.root}
                        type="button"
                        onClick={() => onJumpAnalyzeDrive(d.root)}
                        className="block w-full cursor-pointer px-2.5 py-2 text-left transition-colors hover:bg-[var(--hover)]"
                        style={{ borderBottom: "1px solid var(--hairline)" }}
                      >
                        <div className="flex items-center justify-between text-[12.5px]">
                          <span className="flex items-center gap-2 font-medium">
                            <HardDrive
                              className="h-3.5 w-3.5"
                              aria-hidden="true"
                            />
                            <span>
                              {d.root} {d.label ? `(${d.label})` : ""}
                            </span>
                            <span
                              className="text-[11px]"
                              style={{ color: "var(--muted)" }}
                            >
                              {d.fs_name}
                            </span>
                          </span>
                          <span className="text-[12px] tabular-nums">
                            {t("runtime.diskFree", {
                              free: formatBytes(d.free_bytes),
                              total: formatBytes(d.total_bytes),
                              pct: freePct,
                            })}
                          </span>
                        </div>
                        <div
                          className="mt-1.5 h-1 w-full"
                          style={{ backgroundColor: "var(--hairline)" }}
                        >
                          <div
                            className="h-full"
                            style={{
                              width: `${Math.min(100, usedPct)}%`,
                              backgroundColor:
                                usedPct >= 90
                                  ? "var(--danger-text)"
                                  : "var(--accent)",
                            }}
                          />
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Top Memory Processes */}
              <div className="space-y-1.5">
                <div className="text-[12px] font-semibold">
                  {t("runtime.topProcs")}
                </div>
                <div>
                  {snapshot.top_processes.map((proc) => {
                    const procKey = `${proc.pid}:${proc.creation_ft}`;
                    const canVerifyKill =
                      !proc.protected && Boolean(proc.creation_ft);
                    return (
                      <div
                        key={procKey}
                        className="group flex items-center justify-between gap-2 px-2 py-1.5 text-[12px] transition-colors hover:bg-[var(--hover)]"
                        style={{ borderBottom: "1px solid var(--hairline)" }}
                      >
                        <div className="flex min-w-0 flex-1 items-center gap-2">
                          <span className="truncate-cell font-medium">
                            {proc.name}
                          </span>
                          <span
                            className="font-mono-code shrink-0 text-[11px] tabular-nums"
                            style={{ color: "var(--muted)" }}
                          >
                            PID {proc.pid}
                          </span>
                        </div>

                        <div className="flex shrink-0 items-center gap-2">
                          <span className="w-20 text-right font-medium tabular-nums">
                            {formatBytes(proc.rss_bytes)}
                          </span>
                          <button
                            type="button"
                            onClick={() => onAskAiProcess(proc)}
                            title={t("common.askAi")}
                            aria-label={`${t("common.askAi")} ${proc.name}`}
                            className="flex h-6 w-6 items-center justify-center opacity-0 group-hover:opacity-100 focus-visible:opacity-100 hover:bg-[var(--selected)]"
                            style={{ color: "var(--accent-text)" }}
                          >
                            <MessageCircleQuestion
                              className="h-3.5 w-3.5"
                              aria-hidden="true"
                            />
                          </button>
                          {canVerifyKill ? (
                            confirmKey === procKey ? (
                              <button
                                type="button"
                                onClick={() => {
                                  setConfirmKey(null);
                                  onKillPid(
                                    proc.pid,
                                    proc.creation_ft,
                                    proc.name,
                                  );
                                }}
                                className="px-1.5 py-0.5 text-[11px] font-medium"
                                style={{
                                  backgroundColor: "var(--danger-solid)",
                                  color: "#fff",
                                }}
                              >
                                {t("runtime.confirmKill")}
                              </button>
                            ) : (
                              <button
                                type="button"
                                onClick={() => setConfirmKey(procKey)}
                                title={t("runtime.killTitle")}
                                aria-label={`${t("runtime.killTitle")} ${proc.name}`}
                                className="flex h-6 w-6 items-center justify-center opacity-0 group-hover:opacity-100 focus-visible:opacity-100 hover:bg-[var(--danger-bg)]"
                                style={{ color: "var(--danger-text)" }}
                              >
                                <Square
                                  className="h-3 w-3 fill-current"
                                  aria-hidden="true"
                                />
                              </button>
                            )
                          ) : (
                            <span className="w-6" />
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            </>
          )}
        </div>
      </div>
    </section>
  );
}

interface StatusRightPaneProps {
  width: number;
  ports: ListeningPortInfo[];
  onKillPid: (pid: number, creationFt: string, label: string) => void;
  onAskAiPort: (port: ListeningPortInfo) => void;
  advisorOpen: boolean;
  onToggleAdvisor: () => void;
  advisorLabel: string | null;
  advisorTurns: UiChatTurn[];
  advisorBusy: boolean;
  onSendAdvisor: (q: string) => void;
  onStopAdvisor: () => void;
}

export const StatusRightPane = forwardRef<HTMLElement, StatusRightPaneProps>(
  function StatusRightPane(
    {
      width,
      ports,
      onKillPid,
      onAskAiPort,
      advisorOpen,
      onToggleAdvisor,
      advisorLabel,
      advisorTurns,
      advisorBusy,
      onSendAdvisor,
      onStopAdvisor,
    },
    ref,
  ) {
    const { t } = useI18n();
    const [devOnly, setDevOnly] = useState(true);
    const [query, setQuery] = useState("");
    // Identity-bound confirmation key (`${port}:${pid}:${creation_ft}`) (P1-01)!
    const [confirmKey, setConfirmKey] = useState<string | null>(null);

    useEffect(() => {
      if (!confirmKey) return;
      const stillMatches = ports.some(
        (p) => `${p.port}:${p.pid}:${p.creation_ft}` === confirmKey,
      );
      if (!stillMatches) {
        setConfirmKey(null);
      }
    }, [ports, confirmKey]);

    const visiblePorts = useMemo(() => {
      const q = query.trim().toLowerCase();
      return ports.filter((p) => {
        if (devOnly && !p.is_dev_port) return false;
        if (!q) return true;
        return (
          String(p.port).includes(q) ||
          p.process_name.toLowerCase().includes(q) ||
          String(p.pid).includes(q)
        );
      });
    }, [ports, devOnly, query]);

    return (
      <aside
        ref={ref}
        aria-label={t("runtime.portsAria")}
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
            {t("runtime.portsTitle")}
          </span>
          <div data-tauri-drag-region className="flex-1 self-stretch" />
          <WindowControls />
        </header>

        <div
          className="flex shrink-0 items-center gap-2 px-3 py-2"
          style={{ borderBottom: "1px solid var(--hairline)" }}
        >
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t("runtime.portsFilter")}
            className="h-7 flex-1 px-2 text-[12px]"
            style={{
              backgroundColor: "var(--surface)",
              border: "1px solid var(--hairline)",
              color: "var(--ink)",
            }}
          />
          <button
            type="button"
            aria-pressed={devOnly}
            onClick={() => setDevOnly((v) => !v)}
            className="h-7 shrink-0 px-2 text-[11.5px] transition-colors hover:bg-[var(--hover)]"
            style={{
              backgroundColor: devOnly ? "var(--selected)" : "transparent",
              border: "1px solid var(--hairline)",
              color: devOnly ? "var(--ink)" : "var(--muted)",
            }}
          >
            {devOnly ? t("runtime.devPortsOnly") : t("runtime.allPorts")}
          </button>
        </div>

        <div className="atlas-scroll flex-1 overflow-y-auto px-3 py-2">
          {visiblePorts.length === 0 ? (
            <div
              className="py-8 text-center text-[12px]"
              style={{ color: "var(--muted)" }}
            >
              {devOnly ? t("runtime.noDevPorts") : t("runtime.noMatchPorts")}
            </div>
          ) : (
            visiblePorts.map((p) => {
              const key = `${p.port}:${p.pid}:${p.creation_ft}`;
              const canVerifyKill = !p.protected && Boolean(p.creation_ft);
              return (
                <div
                  key={key}
                  className="group flex items-center justify-between gap-2 py-2 text-[12px]"
                  style={{ borderBottom: "1px solid var(--hairline)" }}
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5">
                      <span
                        className="font-mono-code font-semibold tabular-nums"
                        style={{
                          color: p.is_dev_port
                            ? "var(--accent-text)"
                            : "var(--ink)",
                        }}
                      >
                        :{p.port}
                      </span>
                      <span className="truncate-cell font-medium">
                        {p.process_name}
                      </span>
                    </div>
                    <div
                      className="font-mono-code text-[11px] tabular-nums"
                      style={{ color: "var(--muted)" }}
                    >
                      {p.local_addr} · PID {p.pid}
                    </div>
                  </div>

                  <div className="flex shrink-0 items-center gap-1">
                    <button
                      type="button"
                      onClick={() => onAskAiPort(p)}
                      title={t("common.askAi")}
                      aria-label={`${t("common.askAi")} :${p.port}`}
                      className="flex h-6 w-6 items-center justify-center opacity-0 group-hover:opacity-100 focus-visible:opacity-100 hover:bg-[var(--hover)]"
                      style={{ color: "var(--accent-text)" }}
                    >
                      <MessageCircleQuestion
                        className="h-3.5 w-3.5"
                        aria-hidden="true"
                      />
                    </button>
                    {canVerifyKill ? (
                      confirmKey === key ? (
                        <button
                          type="button"
                          onClick={() => {
                            setConfirmKey(null);
                            onKillPid(
                              p.pid,
                              p.creation_ft,
                              `${p.process_name} (:${p.port})`,
                            );
                          }}
                          className="px-2 py-0.5 text-[11px] font-medium"
                          style={{
                            backgroundColor: "var(--danger-solid)",
                            color: "#fff",
                          }}
                        >
                          {t("runtime.confirmRelease")}
                        </button>
                      ) : (
                        <button
                          type="button"
                          onClick={() => setConfirmKey(key)}
                          className="px-2 py-0.5 text-[11px] hover:bg-[var(--danger-bg)]"
                          style={{
                            border: "1px solid var(--hairline-strong)",
                            color: "var(--danger-text)",
                          }}
                        >
                          {t("runtime.release")}
                        </button>
                      )
                    ) : (
                      <span
                        className="text-[10.5px]"
                        style={{ color: "var(--muted)" }}
                      >
                        {t("common.system")}
                      </span>
                    )}
                  </div>
                </div>
              );
            })
          )}
        </div>

        <RightAdvisorSection
          open={advisorOpen}
          onToggle={onToggleAdvisor}
          label={advisorLabel}
          turns={advisorTurns}
          busy={advisorBusy}
          onSend={onSendAdvisor}
          onStop={onStopAdvisor}
        />
      </aside>
    );
  },
);
