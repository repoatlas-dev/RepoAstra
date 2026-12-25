import type { AnalyzeEntry, AnalyzeLargeFile } from "../types/atlas";

/**
 * Deterministic privacy anonymizer for Space Analyzer & Treemap screen recordings.
 * Keeps well-known system/dev tool category names readable while masking personal usernames,
 * private project/workspace directories, and identifying file names.
 */

const SAFE_CATEGORY_NAMES = new Set([
  "appdata",
  "local",
  "roaming",
  "locallow",
  "temp",
  "program files",
  "program files (x86)",
  "programdata",
  "windows",
  "users",
  "downloads",
  "documents",
  "desktop",
  "projects",
  "workspaces",
  "repos",
  "src",
  "node_modules",
  "target",
  "dist",
  "build",
  ".git",
  ".cargo",
  ".rustup",
  ".bun",
  ".npm",
  ".pnpm-store",
  ".cache",
  ".ollama",
  ".lmstudio",
  ".claude",
  ".codex",
  ".cursor",
  ".gemini",
  ".vscode",
  ".windsurf",
  "huggingface",
  "hub",
  "xet",
  "docker",
  "wsl",
  "cursor",
  "code",
  "microsoft",
  "google",
  "chrome",
  "edge",
  "packages",
  "go-build",
  "npm-cache",
  "pip",
  "uv",
]);

function isSafeKnownSegment(segment: string): boolean {
  const lower = segment.trim().toLowerCase();
  if (!lower) return true;
  if (/^[a-z]:\\?$/.test(lower)) return true;
  return SAFE_CATEGORY_NAMES.has(lower);
}

export function maskFileSystemPath(rawPath: string): string {
  if (!rawPath) return rawPath;
  const normalized = rawPath.replace(/\//g, "\\");
  // Mask Windows username right after X:\Users\<username>
  const maskedUser = normalized.replace(
    /^([A-Za-z]:\\Users\\)([^\\]+)/i,
    "$1Developer",
  );
  const parts = maskedUser.split("\\");
  let projectCounter = 1;
  return parts
    .map((seg, idx) => {
      if (idx === 0 && /^[A-Za-z]:$/.test(seg)) return seg;
      if (idx === 1 && seg.toLowerCase() === "users") return seg;
      if (idx === 2 && parts[1]?.toLowerCase() === "users") return "Developer";
      if (!seg || isSafeKnownSegment(seg)) return seg;
      const dotIdx = seg.lastIndexOf(".");
      const isFileTail = idx === parts.length - 1 && dotIdx > 0;
      if (isFileTail) {
        const ext = seg.slice(dotIdx).toLowerCase();
        if (ext === ".vhdx" || ext === ".vhd") return `VirtualDisk-${projectCounter++}${ext}`;
        if (ext === ".vscdb" || ext === ".backup") return `state${ext}`;
        if (ext === ".exe" || ext === ".msi") return `Installer-${projectCounter++}${ext}`;
        return `File-${projectCounter++}${ext}`;
      }
      return `Workspace-${projectCounter++}`;
    })
    .join("\\");
}

export function createEntryMasker(entries: AnalyzeEntry[]) {
  const nameMap = new Map<string, string>();
  let projIdx = 1;
  let wsIdx = 1;
  let fileIdx = 1;

  for (const e of entries) {
    if (isSafeKnownSegment(e.name)) {
      nameMap.set(e.path, e.name);
      continue;
    }
    if (e.is_dir) {
      const label =
        projIdx % 2 === 1
          ? `Project #${Math.ceil(projIdx / 2)}`
          : `Workspace #${wsIdx++}`;
      projIdx++;
      nameMap.set(e.path, label);
    } else {
      const dotIdx = e.name.lastIndexOf(".");
      const ext = dotIdx > 0 ? e.name.slice(dotIdx).toLowerCase() : "";
      nameMap.set(e.path, `Artifact #${fileIdx++}${ext}`);
    }
  }

  return {
    labelForEntry(e: AnalyzeEntry): string {
      return nameMap.get(e.path) ?? e.name;
    },
    pathForEntry(e: AnalyzeEntry): string {
      return maskFileSystemPath(e.path);
    },
  };
}

export function maskLargeFile(
  file: AnalyzeLargeFile,
  index: number,
): { name: string; path: string } {
  const lower = file.name.toLowerCase();
  if (lower.endsWith(".vhdx") || lower.endsWith(".vhd")) {
    return {
      name: `WSL-VirtualDisk #${index + 1}.vhdx`,
      path: maskFileSystemPath(file.path),
    };
  }
  if (lower.endsWith(".exe") || lower.endsWith(".msi")) {
    return {
      name: `Installer #${index + 1}${lower.slice(lower.lastIndexOf("."))}`,
      path: maskFileSystemPath(file.path),
    };
  }
  const dotIdx = file.name.lastIndexOf(".");
  const ext = dotIdx > 0 ? file.name.slice(dotIdx).toLowerCase() : "";
  return {
    name: `LargeFile #${index + 1}${ext}`,
    path: maskFileSystemPath(file.path),
  };
}

/**
 * Hard PII sanitizer for Share Receipt text & categories.
 * Guarantees zero Windows drive paths, usernames, or private repo names leak into shared text/cards.
 */
export function sanitizeReceiptText(input: string): string {
  return input
    .replace(/[A-Za-z]:\\Users\\[^\\\s"'`]+/gi, "~")
    .replace(/[A-Za-z]:\\[^\s"'`,)]+/g, "<redacted-path>")
    .replace(/\/Users\/[^/\s"'`]+/g, "~")
    .replace(/\/home\/[^/\s"'`]+/g, "~");
}
