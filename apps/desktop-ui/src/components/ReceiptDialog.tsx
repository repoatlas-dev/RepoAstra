import { useEffect, useId, useRef, useState } from "react";
import { Check, Copy, Download, Image, ShieldCheck, X } from "lucide-react";
import { buildRedactedReceipt } from "../api/client";
import { useI18n, type Locale } from "../i18n";
import type {
  BuildRedactedReceiptInput,
  RedactedReceipt,
} from "../types/atlas";
import { formatBytes } from "../utils/format";

interface ReceiptDialogProps {
  open: boolean;
  input: Omit<BuildRedactedReceiptInput, "locale"> | null;
  defaultTheme: "light" | "dark";
  onClose: () => void;
  onNotify: (tone: "info" | "ok" | "err", msg: string) => void;
}

function fitCanvasText(
  ctx: CanvasRenderingContext2D,
  text: string,
  maxWidth: number,
): string {
  if (ctx.measureText(text).width <= maxWidth) return text;
  let end = text.length;
  while (end > 1 && ctx.measureText(`${text.slice(0, end)}…`).width > maxWidth) {
    end -= 1;
  }
  return `${text.slice(0, Math.max(1, end))}…`;
}

function drawReceiptCanvas(
  canvas: HTMLCanvasElement,
  receipt: RedactedReceipt,
  cardLocale: Locale,
  theme: "light" | "dark",
): boolean {
  const W = 1200;
  const H = 680;
  const dpr = 2;
  canvas.width = W * dpr;
  canvas.height = H * dpr;
  const ctx = canvas.getContext("2d");
  if (!ctx) return false;

  ctx.save();
  ctx.scale(dpr, dpr);

  const isDark = theme === "dark";
  const zh = cardLocale === "zh-CN";

  const bg = isDark ? "#141312" : "#F7F6F3";
  const surface = isDark ? "#1A1917" : "#FFFFFF";
  const ink = isDark ? "#ECE8E0" : "#1C1917";
  const muted = isDark ? "#B5AEA4" : "#524B45";
  const accent = isDark ? "#E6A245" : "#C26D0A";
  const safe = isDark ? "#7CD6A2" : "#146C42";
  const hairline = isDark ? "rgba(255,248,238,0.14)" : "rgba(28,25,23,0.14)";
  const track = isDark ? "rgba(255,248,238,0.10)" : "rgba(28,25,23,0.09)";

  const sans =
    '"Segoe UI Variable Text", "Segoe UI", "Microsoft YaHei UI", system-ui, sans-serif';
  const mono =
    '"Cascadia Code", "JetBrains Mono", Consolas, "Microsoft YaHei UI", monospace';
  const labelFont = zh ? sans : mono;

  // Background (sharp 0px)
  ctx.fillStyle = bg;
  ctx.fillRect(0, 0, W, H);

  // Outer 1px architectural frame
  ctx.fillStyle = surface;
  ctx.fillRect(36, 36, W - 72, H - 72);
  ctx.strokeStyle = hairline;
  ctx.lineWidth = 1;
  ctx.strokeRect(36.5, 36.5, W - 73, H - 73);

  // Top Amber Hairline Anchor
  ctx.fillStyle = accent;
  ctx.fillRect(36, 36, W - 72, 3);

  // Header Row: Geometric Mark + REPOASTRA + Version
  const hx = 76;
  const hy = 78;
  ctx.fillStyle = ink;
  ctx.fillRect(hx, hy, 28, 28);
  ctx.fillStyle = surface;
  ctx.beginPath();
  ctx.arc(hx + 14, hy + 7.5, 3, 0, Math.PI * 2);
  ctx.arc(hx + 8, hy + 20.5, 2.5, 0, Math.PI * 2);
  ctx.arc(hx + 20, hy + 20.5, 2.5, 0, Math.PI * 2);
  ctx.fill();
  ctx.strokeStyle = surface;
  ctx.lineWidth = 2;
  ctx.beginPath();
  ctx.moveTo(hx + 14, hy + 10.5);
  ctx.lineTo(hx + 14, hy + 15);
  ctx.lineTo(hx + 9.2, hy + 18.8);
  ctx.moveTo(hx + 14, hy + 15);
  ctx.lineTo(hx + 18.8, hy + 18.8);
  ctx.stroke();

  ctx.fillStyle = ink;
  ctx.font = `700 21px ${sans}`;
  ctx.fillText("RepoAstra", hx + 40, hy + 21);

  ctx.fillStyle = muted;
  ctx.font = `600 15px ${labelFont}`;
  ctx.fillText(
    fitCanvasText(
      ctx,
      zh
        ? "WINDOWS AI 开发者工作台 · 脱敏战绩卡"
        : "WINDOWS AI WORKBENCH · REDACTED RECEIPT",
      W - 76 - (hx + 164) - 210,
    ),
    hx + 164,
    hy + 20,
  );

  ctx.fillStyle = accent;
  ctx.font = `700 14.5px ${mono}`;
  ctx.textAlign = "right";
  const versionBadge = (receipt.app_version || "v0.2.0").trim();
  ctx.fillText(`${versionBadge} · ZERO UAC`, W - 76, hy + 20);
  ctx.textAlign = "left";

  // Hairline divider
  ctx.fillStyle = hairline;
  ctx.fillRect(76, 128, W - 152, 1);

  // Hero Metric Block
  ctx.fillStyle = muted;
  ctx.font = `600 16px ${sans}`;
  ctx.fillText(
    zh ? "本次安全释放空间" : "SAFELY RECLAIMED SPACE",
    76,
    170,
  );

  ctx.fillStyle = safe;
  ctx.font = `700 66px ${mono}`;
  ctx.fillText(formatBytes(receipt.reclaimed_bytes), 76, 244);

  // Right-side 3 Stat Tiles (flat hairline grid)
  const statX = 680;

  ctx.fillStyle = muted;
  ctx.font = `500 15px ${sans}`;
  ctx.fillText(
    fitCanvasText(
      ctx,
      zh
        ? "默认移入回收站 · 0 密钥触碰 · 0 真实路径泄露"
        : "Recycle Bin default · 0 credentials touched · 0 private paths leaked",
      statX - 96,
    ),
    76,
    279,
  );

  const stats = [
    {
      label: zh ? "清理僵尸 MCP" : "ZOMBIE MCPS CLEARED",
      val: String(receipt.zombies_killed),
      color: receipt.zombies_killed > 0 ? accent : ink,
    },
    {
      label: zh ? "纳管本地项目" : "LOCAL PROJECTS",
      val: String(receipt.projects_count),
      color: ink,
    },
    {
      label: zh ? "Win32 扫描耗时" : "WIN32 SCAN TIME",
      val: `${receipt.elapsed_ms} ms`,
      color: ink,
    },
  ];

  stats.forEach((st, idx) => {
    const sy = 152 + idx * 48;
    ctx.fillStyle = hairline;
    ctx.fillRect(statX, sy + 38, W - 76 - statX, 1);
    ctx.fillStyle = muted;
    ctx.font = `600 15.5px ${labelFont}`;
    ctx.fillText(st.label, statX, sy + 23);
    ctx.fillStyle = st.color;
    ctx.font = `700 24px ${mono}`;
    ctx.textAlign = "right";
    ctx.fillText(st.val, W - 76, sy + 24);
    ctx.textAlign = "left";
  });

  // Hairline divider
  ctx.fillStyle = hairline;
  ctx.fillRect(76, 314, W - 152, 1);

  // Top 3 Redacted Categories with 0px horizontal bars
  ctx.fillStyle = muted;
  ctx.font = `600 15px ${labelFont}`;
  ctx.fillText(
    zh ? "空间吞噬 TOP 类别（已脱敏）" : "TOP RECLAIMED CATEGORIES (REDACTED)",
    76,
    352,
  );

  const rawCats = Array.isArray(receipt.top_categories)
    ? receipt.top_categories.filter((c) => c && typeof c.bytes === "number")
    : [];
  const cats = rawCats.slice(0, 3);

  if (cats.length === 0) {
    ctx.fillStyle = muted;
    ctx.font = `500 16px ${sans}`;
    ctx.fillText(
      zh ? "本次会话尚无已执行分类明细" : "No category breakdown recorded in this session yet",
      76,
      406,
    );
  } else {
    const maxBytes = Math.max(1, ...cats.map((c) => Math.max(0, c.bytes)));

    cats.forEach((cat, idx) => {
      const cy = 382 + idx * 62;
      const barW = W - 152;
      const safeBytes = Math.max(0, cat.bytes);
      const ratio =
        safeBytes <= 0 ? 0 : Math.max(0.02, Math.min(1, safeBytes / maxBytes));
      const labelText = zh
        ? cat.label_zh || cat.category
        : cat.label_en || cat.category;

      ctx.fillStyle = ink;
      ctx.font = `600 16.5px ${sans}`;
      ctx.fillText(fitCanvasText(ctx, labelText, barW - 180), 76, cy + 16);

      ctx.fillStyle = accent;
      ctx.font = `700 16.5px ${mono}`;
      ctx.textAlign = "right";
      ctx.fillText(formatBytes(safeBytes), W - 76, cy + 16);
      ctx.textAlign = "left";

      // Bar track
      ctx.fillStyle = track;
      ctx.fillRect(76, cy + 28, barW, 10);
      // Bar fill
      if (ratio > 0) {
        ctx.fillStyle = idx === 0 ? accent : idx === 1 ? safe : muted;
        ctx.fillRect(76, cy + 28, Math.round(barW * ratio), 10);
      }
    });
  }

  // Footer
  ctx.fillStyle = hairline;
  ctx.fillRect(76, H - 96, W - 152, 1);

  ctx.fillStyle = ink;
  ctx.font = `600 15px ${mono}`;
  ctx.fillText("github.com/repoastra/RepoAstra", 76, H - 60);

  ctx.fillStyle = muted;
  ctx.font = `600 14.5px ${labelFont}`;
  ctx.textAlign = "right";
  ctx.fillText(
    zh
      ? "纯本地生成 · Rust + Win32 NT 原生引擎"
      : "100% LOCAL · RUST + WIN32 NT ENGINE",
    W - 76,
    H - 60,
  );
  ctx.textAlign = "left";

  ctx.restore();
  return true;
}

export function ReceiptDialog({
  open,
  input,
  defaultTheme,
  onClose,
  onNotify,
}: ReceiptDialogProps) {
  const { locale, isZh, t } = useI18n();
  const dialogRef = useRef<HTMLDialogElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const reqSeqRef = useRef(0);
  const titleId = useId();

  const [cardLocale, setCardLocale] = useState<Locale>(locale);
  const [cardTheme, setCardTheme] = useState<"light" | "dark">(defaultTheme);
  const [receipt, setReceipt] = useState<RedactedReceipt | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [canvasReady, setCanvasReady] = useState(false);
  const [copiedText, setCopiedText] = useState(false);
  const [copiedImg, setCopiedImg] = useState(false);

  useEffect(() => {
    if (open) {
      setCardLocale(locale);
      setCardTheme(defaultTheme);
    } else {
      setReceipt(null);
      setLoadError(null);
      setCanvasReady(false);
    }
  }, [open, locale, defaultTheme]);

  useEffect(() => {
    const dlg = dialogRef.current;
    if (!dlg) return;
    if (open && !dlg.open) {
      dlg.showModal();
    } else if (!open && dlg.open) {
      dlg.close();
    }
  }, [open]);

  useEffect(() => {
    if (!open || !input) return;
    const seq = ++reqSeqRef.current;
    setLoading(true);
    setLoadError(null);
    setReceipt(null);
    setCanvasReady(false);

    buildRedactedReceipt({
      ...input,
      locale: cardLocale,
    })
      .then((res) => {
        if (reqSeqRef.current !== seq) return;
        if (!res.redaction_verified) {
          setLoadError("Redaction verification failed");
          setReceipt(null);
          return;
        }
        setReceipt(res);
      })
      .catch((err) => {
        if (reqSeqRef.current !== seq) return;
        setLoadError(String(err));
        setReceipt(null);
      })
      .finally(() => {
        if (reqSeqRef.current === seq) {
          setLoading(false);
        }
      });
  }, [open, input, cardLocale]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!open || loading || loadError || !receipt || !receipt.redaction_verified || !canvas) {
      if (canvas) {
        const ctx = canvas.getContext("2d");
        if (ctx) {
          ctx.clearRect(0, 0, canvas.width, canvas.height);
        }
      }
      setCanvasReady(false);
      return;
    }
    const ok = drawReceiptCanvas(
      canvas,
      receipt,
      cardLocale,
      cardTheme,
    );
    setCanvasReady(ok);
  }, [open, loading, loadError, receipt, cardLocale, cardTheme]);

  const exportReady = Boolean(
    receipt && receipt.redaction_verified && !loading && !loadError,
  );
  const imageExportReady = exportReady && canvasReady;

  const activeText = exportReady && receipt
    ? cardLocale === "zh-CN"
      ? receipt.text_zh
      : receipt.text_en
    : "";

  const handleCopyText = async () => {
    if (!exportReady || !activeText) return;
    try {
      if (!navigator.clipboard?.writeText) {
        throw new Error("clipboard_unavailable");
      }
      await navigator.clipboard.writeText(activeText);
      setCopiedText(true);
      onNotify("ok", t("receipt.textCopied"));
      window.setTimeout(() => setCopiedText(false), 1800);
    } catch {
      onNotify("err", t("common.clipboardFailed"));
    }
  };

  const downloadCanvasPng = (canvas: HTMLCanvasElement): boolean => {
    try {
      const url = canvas.toDataURL("image/png");
      if (!url.startsWith("data:image/png")) return false;
      const a = document.createElement("a");
      a.href = url;
      a.download = `repoastra-receipt-${cardLocale}.png`;
      a.click();
      return true;
    } catch {
      return false;
    }
  };

  const handleCopyImage = async () => {
    const canvas = canvasRef.current;
    if (!imageExportReady || !canvas) return;
    try {
      const blob = await new Promise<Blob | null>((resolve) =>
        canvas.toBlob(resolve, "image/png"),
      );
      if (!blob) throw new Error("blob_failed");
      if (
        typeof ClipboardItem !== "undefined" &&
        navigator.clipboard?.write
      ) {
        await navigator.clipboard.write([
          new ClipboardItem({ "image/png": blob }),
        ]);
        setCopiedImg(true);
        onNotify("ok", t("receipt.imageCopied"));
        window.setTimeout(() => setCopiedImg(false), 1800);
      } else if (downloadCanvasPng(canvas)) {
        onNotify("info", t("receipt.imageCopyFallback"));
      } else {
        onNotify("err", t("receipt.imageDownloadFailed"));
      }
    } catch {
      if (downloadCanvasPng(canvas)) {
        onNotify("info", t("receipt.imageCopyFallback"));
      } else {
        onNotify("err", t("receipt.imageDownloadFailed"));
      }
    }
  };

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby={titleId}
      onClose={() => {
        if (dialogRef.current) dialogRef.current.returnValue = "";
        onClose();
      }}
      {...({ closedby: "closerequest" } as Record<string, string>)}
      className="atlas-dialog"
      style={{ width: "min(680px, calc(100vw - 32px))" }}
    >
      {/* Header */}
      <div
        className="flex shrink-0 items-center justify-between gap-3 px-5 py-3.5"
        style={{ borderBottom: "1px solid var(--hairline)" }}
      >
        <div>
          <div className="flex items-center gap-2">
            <h1 id={titleId} className="text-[14.5px] font-semibold">
              {t("receipt.title")}
            </h1>
            {receipt?.redaction_verified ? (
              <span
                className="inline-flex items-center gap-1 px-1.5 py-0.5 text-[10.5px] font-medium"
                style={{
                  backgroundColor: "var(--safe-bg)",
                  color: "var(--safe-text)",
                }}
              >
                <ShieldCheck className="h-3 w-3" aria-hidden="true" />
                <span>{t("receipt.verifiedBadge")}</span>
              </span>
            ) : null}
          </div>
          <div className="mt-0.5 text-[11.5px]" style={{ color: "var(--muted)" }}>
            {t("receipt.subtitle")}
          </div>
        </div>
        <button
          type="button"
          onClick={() => dialogRef.current?.close()}
          aria-label={t("common.close")}
          className="flex h-7 w-7 items-center justify-center hover:bg-[var(--hover)]"
          style={{ color: "var(--muted)" }}
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>

      {/* Body */}
      <div className="atlas-scroll flex-1 space-y-4 overflow-y-auto px-5 py-4">
        {/* Card Language + Theme Controls */}
        <div className="flex flex-wrap items-center justify-between gap-3 text-[12px]">
          <div className="flex items-center gap-2">
            <span style={{ color: "var(--muted)" }}>
              {t("receipt.cardLang")}
            </span>
            <div
              className="flex"
              style={{ border: "1px solid var(--hairline-strong)" }}
            >
              {(
                [
                  { id: "en-US", label: "EN" },
                  { id: "zh-CN", label: isZh ? "中文" : "ZH" },
                ] as const
              ).map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  aria-pressed={cardLocale === opt.id}
                  onClick={() => setCardLocale(opt.id)}
                  className="h-7 px-2.5 text-[11.5px]"
                  style={{
                    backgroundColor:
                      cardLocale === opt.id ? "var(--selected)" : "transparent",
                    color: cardLocale === opt.id ? "var(--ink)" : "var(--muted)",
                    fontWeight: cardLocale === opt.id ? 600 : 400,
                  }}
                >
                  {opt.label}
                </button>
              ))}
            </div>
          </div>

          <div className="flex items-center gap-2">
            <span style={{ color: "var(--muted)" }}>
              {t("receipt.cardTheme")}
            </span>
            <div
              className="flex"
              style={{ border: "1px solid var(--hairline-strong)" }}
            >
              {(
                [
                  { id: "dark", label: t("settings.themeDark") },
                  { id: "light", label: t("settings.themeLight") },
                ] as const
              ).map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  aria-pressed={cardTheme === opt.id}
                  onClick={() => setCardTheme(opt.id)}
                  className="h-7 px-2.5 text-[11.5px]"
                  style={{
                    backgroundColor:
                      cardTheme === opt.id ? "var(--selected)" : "transparent",
                    color: cardTheme === opt.id ? "var(--ink)" : "var(--muted)",
                    fontWeight: cardTheme === opt.id ? 600 : 400,
                  }}
                >
                  {opt.label}
                </button>
              ))}
            </div>
          </div>
        </div>

        {/* Loading / Fail-Closed Verification Error Banner */}
        {loading ? (
          <div
            role="status"
            className="px-3 py-2 text-[12px]"
            style={{
              backgroundColor: "var(--bg)",
              border: "1px solid var(--hairline)",
              color: "var(--muted)",
            }}
          >
            {t("receipt.loading")}
          </div>
        ) : loadError ? (
          <div
            role="alert"
            className="px-3 py-2 text-[12px]"
            style={{
              backgroundColor: "var(--danger-bg)",
              color: "var(--danger-text)",
            }}
          >
            {t("receipt.error", { err: loadError })}
          </div>
        ) : null}

        {/* 1. Canvas 0px HD Minimalist Card */}
        <div
          className="overflow-hidden"
          style={{ border: "1px solid var(--hairline-strong)" }}
        >
          <canvas
            ref={canvasRef}
            className="block h-auto w-full"
            aria-label={t("receipt.title")}
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={!imageExportReady}
            onClick={() => void handleCopyImage()}
            className="atlas-btn-primary flex h-8 items-center gap-1.5 px-3.5 text-[12px] font-medium disabled:opacity-45"
          >
            {copiedImg ? (
              <Check className="h-3.5 w-3.5" aria-hidden="true" />
            ) : (
              <Image className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            <span>{copiedImg ? t("common.copied") : t("receipt.copyImage")}</span>
          </button>

          <button
            type="button"
            disabled={!imageExportReady}
            onClick={() => {
              if (canvasRef.current && downloadCanvasPng(canvasRef.current)) {
                onNotify("info", t("receipt.imageDownloadRequested"));
              } else {
                onNotify("err", t("receipt.imageDownloadFailed"));
              }
            }}
            className="flex h-8 items-center gap-1.5 px-3 text-[12px] hover:bg-[var(--hover)] disabled:opacity-45"
            style={{
              border: "1px solid var(--hairline-strong)",
              color: "var(--ink)",
            }}
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{t("receipt.savePng")}</span>
          </button>
        </div>

        {/* 2. 5-Line Plain Text / Markdown Copy Box */}
        <div
          className="space-y-2 pt-3"
          style={{ borderTop: "1px solid var(--hairline)" }}
        >
          <div className="flex items-center justify-between gap-2">
            <span className="text-[12px] font-semibold">
              {t("receipt.textTitle")}
            </span>
            <button
              type="button"
              disabled={!exportReady}
              onClick={() => void handleCopyText()}
              className="flex h-7 items-center gap-1.5 px-2.5 text-[11.5px] font-medium hover:bg-[var(--hover)] disabled:opacity-45"
              style={{
                border: "1px solid var(--hairline-strong)",
                color: "var(--ink)",
              }}
            >
              {copiedText ? (
                <Check
                  className="h-3 w-3"
                  style={{ color: "var(--safe-text)" }}
                  aria-hidden="true"
                />
              ) : (
                <Copy className="h-3 w-3" aria-hidden="true" />
              )}
              <span>
                {copiedText ? t("common.copied") : t("receipt.copyText")}
              </span>
            </button>
          </div>
          <pre
            className="font-mono-code whitespace-pre-wrap break-words p-3 text-[11.5px] leading-relaxed"
            style={{
              backgroundColor: "var(--bg)",
              border: "1px solid var(--hairline)",
              color: "var(--ink)",
            }}
          >
            {activeText}
          </pre>
        </div>
      </div>
    </dialog>
  );
}
