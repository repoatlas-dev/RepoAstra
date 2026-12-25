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
export function formatObservedTime(unixSeconds: number | null | undefined): string {
  if (!unixSeconds) return "—";
  const nowS = Math.floor(Date.now() / 1000);
  const diff = nowS - unixSeconds;
  if (diff < 0) return formatDateIso(unixSeconds);
  if (diff < 60) return "刚刚";
  if (diff < 3600) return `${Math.floor(diff / 60)} 分钟前`;
  if (diff < 86400) return `${Math.floor(diff / 3600)} 小时前`;
  if (diff < 7 * 86400) return `${Math.floor(diff / 86400)} 天前`;
  return formatDateIso(unixSeconds);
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
      return "agy";
    case "codex":
      return "Codex";
    case "claude":
      return "Claude";
    case "disk":
      return "Disk";
    default:
      return src;
  }
}

export function locationStateLabel(state: string | null): string {
  switch (state) {
    case "present":
      return "Present";
    case "missing":
      return "Missing";
    case "offline":
      return "Offline (Cloud)";
    case "inaccessible":
      return "Inaccessible";
    case "unresolved":
      return "Unresolved";
    default:
      return "Unknown";
  }
}
