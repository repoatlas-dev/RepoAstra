import { useEffect, useMemo, useRef, useState } from "react";
import { Folder } from "lucide-react";
import { useI18n } from "../i18n";
import type { AnalyzeEntry } from "../types/atlas";
import { formatBytes, formatBytesCapped } from "../utils/format";
import { createEntryMasker } from "../utils/privacyMask";

interface TreemapInputItem {
  id: string;
  name: string;
  displayPath: string;
  bytes: number;
  sharePct: number;
  isDir: boolean;
  isOther?: boolean;
  otherCount?: number;
  entry?: AnalyzeEntry;
  toneIndex: number;
}

interface LayoutRect {
  item: TreemapInputItem;
  x: number;
  y: number;
  w: number;
  h: number;
}

function squarifyLayout(
  items: TreemapInputItem[],
  width: number,
  height: number,
): LayoutRect[] {
  if (width <= 2 || height <= 2 || items.length === 0) return [];
  const totalBytes = items.reduce((acc, it) => acc + Math.max(0, it.bytes), 0);
  if (totalBytes <= 0) return [];

  const totalArea = width * height;
  const scaled = items
    .filter((it) => it.bytes > 0)
    .sort((a, b) => b.bytes - a.bytes)
    .map((item) => ({
      item,
      area: (item.bytes / totalBytes) * totalArea,
    }));

  const rects: LayoutRect[] = [];
  let rx = 0;
  let ry = 0;
  let rw = width;
  let rh = height;
  let idx = 0;

  const worstRatio = (rowAreas: number[], shortSide: number): number => {
    if (rowAreas.length === 0 || shortSide <= 0) return Infinity;
    const sum = rowAreas.reduce((a, b) => a + b, 0);
    if (sum <= 0) return Infinity;
    let maxA = 0;
    let minA = Infinity;
    for (const a of rowAreas) {
      if (a > maxA) maxA = a;
      if (a < minA) minA = a;
    }
    const s2 = shortSide * shortSide;
    const sum2 = sum * sum;
    return Math.max((s2 * maxA) / sum2, sum2 / (s2 * minA));
  };

  while (idx < scaled.length && rw > 0.5 && rh > 0.5) {
    const horizontalStrip = rw >= rh;
    const shortSide = horizontalStrip ? rh : rw;

    const row: typeof scaled = [scaled[idx]];
    const rowAreas: number[] = [scaled[idx].area];
    let curWorst = worstRatio(rowAreas, shortSide);
    idx += 1;

    while (idx < scaled.length) {
      const next = scaled[idx];
      const nextAreas = [...rowAreas, next.area];
      const nextWorst = worstRatio(nextAreas, shortSide);
      if (nextWorst <= curWorst) {
        row.push(next);
        rowAreas.push(next.area);
        curWorst = nextWorst;
        idx += 1;
      } else {
        break;
      }
    }

    const rowSum = rowAreas.reduce((a, b) => a + b, 0);
    const stripThickness = shortSide > 0 ? rowSum / shortSide : 0;

    if (horizontalStrip) {
      let curY = ry;
      for (let i = 0; i < row.length; i++) {
        const blockH =
          i === row.length - 1
            ? Math.max(0, ry + rh - curY)
            : stripThickness > 0
              ? row[i].area / stripThickness
              : 0;
        rects.push({
          item: row[i].item,
          x: rx,
          y: curY,
          w: Math.min(rw, stripThickness),
          h: blockH,
        });
        curY += blockH;
      }
      rx += stripThickness;
      rw = Math.max(0, rw - stripThickness);
    } else {
      let curX = rx;
      for (let i = 0; i < row.length; i++) {
        const blockW =
          i === row.length - 1
            ? Math.max(0, rx + rw - curX)
            : stripThickness > 0
              ? row[i].area / stripThickness
              : 0;
        rects.push({
          item: row[i].item,
          x: curX,
          y: ry,
          w: blockW,
          h: Math.min(rh, stripThickness),
        });
        curX += blockW;
      }
      ry += stripThickness;
      rh = Math.max(0, rh - stripThickness);
    }
  }

  return rects;
}

const FOLDER_TONES = [
  "var(--tm-0)",
  "var(--tm-1)",
  "var(--tm-2)",
  "var(--tm-3)",
  "var(--tm-4)",
  "var(--tm-5)",
] as const;

interface SpaceTreemapProps {
  entries: AnalyzeEntry[];
  totalBytes: number;
  selectedPath: string | null;
  privacyMask?: boolean;
  height?: number;
  fillHeight?: boolean;
  onSelectEntry: (entry: AnalyzeEntry) => void;
  onDrillDir: (path: string) => void;
}

export function SpaceTreemap({
  entries,
  totalBytes,
  selectedPath,
  privacyMask = false,
  height = 248,
  fillHeight = false,
  onSelectEntry,
  onDrillDir,
}: SpaceTreemapProps) {
  const { t } = useI18n();
  const hostRef = useRef<HTMLDivElement>(null);
  const [size, setSize] = useState<{ w: number; h: number }>({ w: 0, h: 0 });
  const [hoveredId, setHoveredId] = useState<string | null>(null);

  useEffect(() => {
    const el = hostRef.current;
    if (!el) return;
    const update = () => {
      const rect = el.getBoundingClientRect();
      setSize((prev) =>
        Math.abs(prev.w - rect.width) > 1 || Math.abs(prev.h - rect.height) > 1
          ? { w: rect.width, h: rect.height }
          : prev,
      );
    };
    update();
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const masker = useMemo(() => createEntryMasker(entries), [entries]);

  const prepared = useMemo<TreemapInputItem[]>(() => {
    const nonZero = entries.filter((e) => e.bytes > 0);
    if (nonZero.length === 0) return [];
    const denom =
      totalBytes > 0 ? totalBytes : nonZero.reduce((a, b) => a + b.bytes, 0);

    const major: TreemapInputItem[] = [];
    let otherBytes = 0;
    let otherCount = 0;
    let folderToneCursor = 0;

    for (const e of nonZero) {
      const pct = denom > 0 ? (e.bytes / denom) * 100 : 0;
      if (major.length < 30 && (pct >= 0.45 || major.length < 8)) {
        const toneIndex = e.is_dir
          ? folderToneCursor++ % FOLDER_TONES.length
          : -1;
        major.push({
          id: e.path,
          name: privacyMask ? masker.labelForEntry(e) : e.name,
          displayPath: privacyMask ? masker.pathForEntry(e) : e.path,
          bytes: e.bytes,
          sharePct: Math.round(pct * 10) / 10,
          isDir: e.is_dir,
          entry: e,
          toneIndex,
        });
      } else {
        otherBytes += e.bytes;
        otherCount += 1;
      }
    }

    if (otherCount > 0 && otherBytes > 0) {
      const pct = denom > 0 ? (otherBytes / denom) * 100 : 0;
      const otherLabel = t("space.treemap.other", { count: otherCount });
      major.push({
        id: "__atlas_treemap_other__",
        name: otherLabel,
        displayPath: otherLabel,
        bytes: otherBytes,
        sharePct: Math.round(pct * 10) / 10,
        isDir: false,
        isOther: true,
        otherCount,
        toneIndex: -2,
      });
    }
    return major;
  }, [entries, totalBytes, privacyMask, masker, t]);

  const rects = useMemo(
    () => squarifyLayout(prepared, size.w, size.h),
    [prepared, size.w, size.h],
  );

  const hoveredRect = useMemo(
    () => rects.find((r) => r.item.id === hoveredId) ?? null,
    [rects, hoveredId],
  );

  const activeInfo = hoveredRect?.item ?? null;

  return (
    <div
      className={`flex flex-col ${fillHeight ? "min-h-[340px] flex-1" : "shrink-0"}`}
      data-treemap="true"
    >
      {/* Interactive Squarified Canvas */}
      <div
        ref={hostRef}
        role="region"
        aria-label={t("space.treemap.aria")}
        className={`relative w-full overflow-hidden select-none ${
          fillHeight ? "flex-1" : ""
        }`}
        style={{
          height: fillHeight ? undefined : `${height}px`,
          backgroundColor: "var(--surface)",
          border: "1px solid var(--hairline-strong)",
        }}
      >
        {rects.length === 0 ? (
          <div
            className="flex h-full items-center justify-center text-[12px]"
            style={{ color: "var(--muted)" }}
          >
            {t("space.treemap.empty")}
          </div>
        ) : (
          rects.map((r) => {
            const { item } = r;
            const isSelected = Boolean(
              item.entry && selectedPath === item.entry.path,
            );
            const bg = item.isOther
              ? "var(--bg)"
              : item.isDir
                ? FOLDER_TONES[item.toneIndex]
                : "var(--tm-file)";

            const showFull = r.w >= 96 && r.h >= 46;
            const showCompact = !showFull && r.w >= 58 && r.h >= 28;
            const showMicro =
              !showFull && !showCompact && r.w >= 40 && r.h >= 18;
            const sizeText = item.entry
              ? formatBytesCapped(item.bytes, item.entry.capped)
              : formatBytes(item.bytes);

            return (
              <button
                key={item.id}
                type="button"
                data-tm-block="true"
                data-selected={isSelected ? "true" : "false"}
                disabled={Boolean(item.isOther)}
                onMouseEnter={() => setHoveredId(item.id)}
                onMouseLeave={() =>
                  setHoveredId((prev) => (prev === item.id ? null : prev))
                }
                onFocus={() => setHoveredId(item.id)}
                onClick={() => {
                  if (item.entry) onSelectEntry(item.entry);
                }}
                onDoubleClick={() => {
                  if (item.entry?.is_dir) onDrillDir(item.entry.path);
                }}
                onKeyDown={(ev) => {
                  if (ev.key === "Enter" && item.entry?.is_dir && isSelected) {
                    ev.preventDefault();
                    onDrillDir(item.entry.path);
                  }
                }}
                aria-label={`${item.name}, ${sizeText}, ${item.sharePct.toFixed(1)}%`}
                title={`${item.name} · ${sizeText} (${item.sharePct.toFixed(1)}%)`}
                className="atlas-tm-block disabled:cursor-default"
                style={{
                  left: `${r.x}px`,
                  top: `${r.y}px`,
                  width: `${r.w}px`,
                  height: `${r.h}px`,
                  backgroundColor: bg,
                  color: "var(--ink)",
                }}
              >
                {showFull ? (
                  <div className="flex h-full flex-col justify-between p-2">
                    <div className="flex min-w-0 items-center gap-1">
                      {item.isDir ? (
                        <Folder
                          className="h-3 w-3 shrink-0 opacity-70"
                          aria-hidden="true"
                        />
                      ) : null}
                      <span className="truncate-cell text-[12px] font-semibold leading-tight">
                        {item.name}
                      </span>
                    </div>
                    <div className="flex items-baseline justify-between gap-1.5 text-[11px] tabular-nums">
                      <span className="truncate-cell font-medium">
                        {sizeText}
                      </span>
                      <span
                        className="shrink-0 text-[10.5px]"
                        style={{ color: "var(--muted)" }}
                      >
                        {item.sharePct.toFixed(1)}%
                      </span>
                    </div>
                  </div>
                ) : showCompact ? (
                  <div className="flex h-full flex-col justify-center px-1.5 py-1">
                    <div className="truncate-cell text-[11px] font-medium leading-tight">
                      {item.name}
                    </div>
                    <div
                      className="truncate-cell text-[10px] tabular-nums"
                      style={{ color: "var(--muted)" }}
                    >
                      {sizeText}
                    </div>
                  </div>
                ) : showMicro ? (
                  <div className="flex h-full items-center justify-center px-1 text-[10px] font-medium tabular-nums">
                    <span className="truncate-cell">{sizeText}</span>
                  </div>
                ) : null}
              </button>
            );
          })
        )}
      </div>

      {/* Quiet 1-line Live Readout Footer */}
      <div
        className="flex h-6 shrink-0 items-center justify-between gap-3 px-2 text-[11px] tabular-nums"
        style={{
          backgroundColor: "var(--bg)",
          borderLeft: "1px solid var(--hairline-strong)",
          borderRight: "1px solid var(--hairline-strong)",
          borderBottom: "1px solid var(--hairline-strong)",
          color: "var(--muted)",
        }}
      >
        {activeInfo ? (
          <>
            <span className="truncate-cell" style={{ color: "var(--ink)" }}>
              {activeInfo.displayPath}
            </span>
            <span className="shrink-0">
              {formatBytes(activeInfo.bytes)} · {activeInfo.sharePct.toFixed(1)}%
              {activeInfo.entry?.is_dir
                ? ` · ${t("space.treemap.filesDrill", {
                    count: activeInfo.entry.file_count.toLocaleString(),
                  })}`
                : ""}
            </span>
          </>
        ) : (
          <>
            <span>{t("space.treemap.footerHint")}</span>
            <span className="shrink-0">
              {t("space.treemap.blocksShown", { count: rects.length })}
            </span>
          </>
        )}
      </div>
    </div>
  );
}
