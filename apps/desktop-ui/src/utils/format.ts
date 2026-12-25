import type { Locale } from "../i18n";

const BYTE_UNITS = ["B", "KB", "MB", "GB", "TB"];

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes == null || !Number.isFinite(bytes)) return "—";
  if (bytes === 0) return "0 B";
  const sign = bytes < 0 ? "-" : "";
  let value = Math.abs(bytes);
  let idx = 0;
  while (value >= 1024 && idx < BYTE_UNITS.length - 1) {
    value /= 1024;
    idx++;
  }
  const precision = idx === 0 ? 0 : value >= 100 ? 0 : 1;
  return `${sign}${value.toFixed(precision)} ${BYTE_UNITS[idx]}`;
}

export function formatBytesCapped(
  bytes: number | null | undefined,
  capped?: boolean,
): string {
  const base = formatBytes(bytes);
  if (!capped || base === "—" || base === "0 B") return base;
  const parts = base.split(" ");
  if (parts.length === 2) return `${parts[0]}+ ${parts[1]}`;
  return `${base}+`;
}

/**
 * Relative timestamp within 7 days, switching to absolute YYYY-MM-DD after 7 days
 * per Quiet Optical Restraint typography discipline.
 */
export function formatObservedTime(
  unixSeconds: number | null | undefined,
  locale: Locale = "en-US",
): string {
  if (!unixSeconds) return "—";
  const nowS = Math.floor(Date.now() / 1000);
  const diff = nowS - unixSeconds;
  if (diff < 0) return formatDateIso(unixSeconds);
  if (locale === "zh-CN") {
    if (diff < 60) return "刚刚";
    if (diff < 3600) return `${Math.floor(diff / 60)} 分钟前`;
    if (diff < 86400) return `${Math.floor(diff / 3600)} 小时前`;
    if (diff < 7 * 86400) return `${Math.floor(diff / 86400)} 天前`;
    return formatDateIso(unixSeconds);
  }
  if (diff < 60) return "just now";
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  if (diff < 7 * 86400) return `${Math.floor(diff / 86400)}d ago`;
  return formatDateIso(unixSeconds);
}

export function formatDurationSeconds(
  seconds: number,
  locale: Locale = "en-US",
): string {
  const s = Math.max(0, Math.floor(seconds));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (locale === "zh-CN") {
    if (d > 0) return `${d}天 ${h}小时`;
    if (h > 0) return `${h}小时 ${m}分`;
    if (m > 0) return `${m} 分钟`;
    return `${s} 秒`;
  }
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m`;
  return `${s}s`;
}

export function formatDateIso(unixSeconds: number): string {
  const d = new Date(unixSeconds * 1000);
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, "0");
  const day = String(d.getDate()).padStart(2, "0");
  return `${y}-${m}-${day}`;
}

export function sourceDisplayName(src: string): string {
  switch (src) {
    case "agy":
      return "Antigravity";
    case "codex":
      return "Codex";
    case "claude":
      return "Claude";
    case "ide":
      return "IDE";
    case "disk":
      return "Disk";
    default:
      return src;
  }
}

export function locationStateLabel(
  state: string | null,
  locale: Locale = "en-US",
): string {
  const zh = locale === "zh-CN";
  switch (state) {
    case "present":
      return zh ? "本地存在" : "Present";
    case "missing":
      return zh ? "路径缺失" : "Missing";
    case "offline":
      return zh ? "云端离线" : "Offline (Cloud)";
    case "inaccessible":
      return zh ? "无访问权限" : "Inaccessible";
    case "unresolved":
      return zh ? "未解析" : "Unresolved";
    default:
      return zh ? "未知" : "Unknown";
  }
}
