import { useEffect, useId, useRef, useState } from "react";
import { FolderPlus, Monitor, Moon, Shield, Sun, Trash2, X } from "lucide-react";
import type { LlmSettings, ScanRoot, WhitelistEntry } from "../types/atlas";
import type { ColorSchemePref } from "../utils/theme";

interface SettingsDialogProps {
  open: boolean;
  settings: LlmSettings;
  scanRoots: ScanRoot[];
  autoScanRoots: string[];
  whitelist: WhitelistEntry[];
  protectedZones: string[];
  colorSchemePref: ColorSchemePref;
  systemScheme: "light" | "dark";
  onChangeColorScheme: (next: ColorSchemePref) => void;
  onClose: () => void;
  onSaveSettings: (next: LlmSettings) => Promise<void>;
  onAddRoot: () => void;
  onRemoveRoot: (id: number) => void;
  onAddWhitelistDir: () => void;
  onRemoveWhitelist: (pathKey: string) => void;
}

export function SettingsDialog({
  open,
  settings,
  scanRoots,
  autoScanRoots,
  whitelist,
  protectedZones,
  colorSchemePref,
  systemScheme,
  onChangeColorScheme,
  onClose,
  onSaveSettings,
  onAddRoot,
  onRemoveRoot,
  onAddWhitelistDir,
  onRemoveWhitelist,
}: SettingsDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const firstControlRef = useRef<HTMLButtonElement>(null);
  const titleId = useId();
  const baseUrlId = useId();
  const apiKeyId = useId();
  const modelId = useId();
  const compactModelId = useId();
  const [draft, setDraft] = useState<LlmSettings>(settings);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    setDraft(settings);
  }, [settings, open]);

  useEffect(() => {
    const dlg = dialogRef.current;
    if (!dlg) return;
    if (open && !dlg.open) {
      dlg.showModal();
      firstControlRef.current?.focus();
    } else if (!open && dlg.open) {
      dlg.close();
    }
  }, [open]);

  const handleSave = async () => {
    setSaving(true);
    try {
      await onSaveSettings(draft);
      dialogRef.current?.close();
    } finally {
      setSaving(false);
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
    >
      <div
        className="flex shrink-0 items-center justify-between px-5 py-4"
        style={{ borderBottom: "1px solid var(--hairline)" }}
      >
        <h1 id={titleId} className="text-[14.5px] font-semibold">
          设置
        </h1>
        <button
          type="button"
          onClick={() => dialogRef.current?.close()}
          aria-label="关闭设置"
          className="flex h-7 w-7 items-center justify-center hover:bg-[var(--hover)]"
          style={{ color: "var(--muted)" }}
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>

      <div className="atlas-scroll flex-1 space-y-6 overflow-y-auto px-5 py-5 text-[12.5px]">
        {/* 1. Appearance (explicit 3-state control per dark-mode-toggle) */}
        <section className="space-y-2">
          <div className="font-semibold">外观</div>
          <div className="grid grid-cols-3 gap-2">
            {(
              [
                {
                  id: "system",
                  label: `跟随系统（当前${systemScheme === "dark" ? "深色" : "浅色"}）`,
                  Icon: Monitor,
                },
                { id: "light", label: "浅色", Icon: Sun },
                { id: "dark", label: "深色", Icon: Moon },
              ] as const
            ).map(({ id, label, Icon }) => {
              const active = colorSchemePref === id;
              return (
                <button
                  key={id}
                  ref={id === "system" ? firstControlRef : undefined}
                  type="button"
                  aria-pressed={active}
                  onClick={() => onChangeColorScheme(id)}
                  className="flex h-9 items-center justify-center gap-1.5 px-2 text-[12px] transition-colors hover:bg-[var(--hover)]"
                  style={{
                    backgroundColor: active ? "var(--selected)" : "var(--bg)",
                    border: active
                      ? "1px solid var(--accent)"
                      : "1px solid var(--hairline)",
                    color: active ? "var(--ink)" : "var(--muted)",
                    fontWeight: active ? 500 : 400,
                  }}
                >
                  <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span className="truncate-cell">{label}</span>
                </button>
              );
            })}
          </div>
        </section>

        {/* 2. AI Model Provider */}
        <section
          className="space-y-3 pt-4"
          style={{ borderTop: "1px solid var(--hairline)" }}
        >
          <div className="font-semibold">AI 模型</div>
          <div className="grid grid-cols-2 gap-2">
            {(
              [
                {
                  id: "codex_cli",
                  title: "本机 Codex CLI",
                  desc: "免填 Key，走本机 codex exec",
                },
                {
                  id: "openai_compat",
                  title: "OpenAI 兼容接口",
                  desc: "支持中转站、DeepSeek、Ollama",
                },
              ] as const
            ).map((opt) => {
              const active = draft.provider === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setDraft((d) => ({ ...d, provider: opt.id }))}
                  className="p-3 text-left transition-colors hover:bg-[var(--hover)]"
                  style={{
                    backgroundColor: active ? "var(--selected)" : "var(--bg)",
                    border: active
                      ? "1px solid var(--accent)"
                      : "1px solid var(--hairline)",
                  }}
                >
                  <div className="font-medium">{opt.title}</div>
                  <div
                    className="mt-0.5 text-[11.5px]"
                    style={{ color: "var(--muted)" }}
                  >
                    {opt.desc}
                  </div>
                </button>
              );
            })}
          </div>

          {draft.provider === "openai_compat" ? (
            <div className="space-y-3 pt-1">
              <div>
                <label
                  htmlFor={baseUrlId}
                  className="mb-1 block text-[11.5px]"
                  style={{ color: "var(--muted)" }}
                >
                  Base URL
                </label>
                <input
                  id={baseUrlId}
                  type="url"
                  value={draft.base_url}
                  onChange={(e) =>
                    setDraft((d) => ({ ...d, base_url: e.target.value }))
                  }
                  placeholder="https://api.openai.com/v1"
                  className="font-mono-code h-8 w-full px-2.5 text-[12px]"
                  style={{
                    backgroundColor: "var(--bg)",
                    border: "1px solid var(--hairline-strong)",
                    color: "var(--ink)",
                  }}
                />
              </div>

              <div>
                <label
                  htmlFor={apiKeyId}
                  className="mb-1 block text-[11.5px]"
                  style={{ color: "var(--muted)" }}
                >
                  API Key（保存在本机 settings.json）
                </label>
                <input
                  id={apiKeyId}
                  type="password"
                  value={draft.api_key}
                  onChange={(e) =>
                    setDraft((d) => ({ ...d, api_key: e.target.value }))
                  }
                  placeholder="sk-..."
                  className="font-mono-code h-8 w-full px-2.5 text-[12px]"
                  style={{
                    backgroundColor: "var(--bg)",
                    border: "1px solid var(--hairline-strong)",
                    color: "var(--ink)",
                  }}
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label
                    htmlFor={modelId}
                    className="mb-1 block text-[11.5px]"
                    style={{ color: "var(--muted)" }}
                  >
                    主对话模型
                  </label>
                  <input
                    id={modelId}
                    type="text"
                    value={draft.model}
                    onChange={(e) =>
                      setDraft((d) => ({ ...d, model: e.target.value }))
                    }
                    placeholder="gpt-4.1-mini"
                    className="font-mono-code h-8 w-full px-2.5 text-[12px]"
                    style={{
                      backgroundColor: "var(--bg)",
                      border: "1px solid var(--hairline-strong)",
                      color: "var(--ink)",
                    }}
                  />
                </div>
                <div>
                  <label
                    htmlFor={compactModelId}
                    className="mb-1 block text-[11.5px]"
                    style={{ color: "var(--muted)" }}
                  >
                    深度清理模型（选填）
                  </label>
                  <input
                    id={compactModelId}
                    type="text"
                    value={draft.compact_model}
                    onChange={(e) =>
                      setDraft((d) => ({ ...d, compact_model: e.target.value }))
                    }
                    placeholder="留空复用主模型"
                    className="font-mono-code h-8 w-full px-2.5 text-[12px]"
                    style={{
                      backgroundColor: "var(--bg)",
                      border: "1px solid var(--hairline-strong)",
                      color: "var(--ink)",
                    }}
                  />
                </div>
              </div>
            </div>
          ) : null}
        </section>

        {/* 3. Delete Mode & Tray Behavior */}
        <section
          className="space-y-2 pt-4"
          style={{ borderTop: "1px solid var(--hairline)" }}
        >
          <div className="font-semibold">删除与窗口行为</div>
          <label className="flex cursor-pointer items-center gap-2 text-[12.5px]">
            <input
              type="checkbox"
              checked={draft.permanent_delete}
              onChange={(e) =>
                setDraft((d) => ({ ...d, permanent_delete: e.target.checked }))
              }
            />
            <span>跳过 Windows 回收站，直接永久删除</span>
          </label>
          <label className="flex cursor-pointer items-center gap-2 text-[12.5px]">
            <input
              type="checkbox"
              checked={Boolean(draft.minimize_to_tray)}
              onChange={(e) =>
                setDraft((d) => ({ ...d, minimize_to_tray: e.target.checked }))
              }
            />
            <span>关闭窗口时最小化到系统托盘（右键托盘图标可彻底退出）</span>
          </label>
        </section>

        {/* 4. Project Auto-Discovery & Disk Scan Roots */}
        <section
          className="space-y-2.5 pt-4"
          style={{ borderTop: "1px solid var(--hairline)" }}
        >
          <div className="flex items-center justify-between">
            <div className="font-semibold">项目发现与扫描目录</div>
            <button
              type="button"
              onClick={onAddRoot}
              className="flex h-7 items-center gap-1.5 px-2.5 text-[12px] font-medium hover:bg-[var(--hover)]"
              style={{
                border: "1px solid var(--hairline-strong)",
                color: "var(--ink)",
              }}
            >
              <FolderPlus className="h-3.5 w-3.5" aria-hidden="true" />
              <span>添加目录</span>
            </button>
          </div>
          <label className="flex cursor-pointer items-center gap-2 text-[12.5px]">
            <input
              type="checkbox"
              checked={draft.auto_discover_projects ?? true}
              onChange={(e) =>
                setDraft((d) => ({
                  ...d,
                  auto_discover_projects: e.target.checked,
                }))
              }
            />
            <span>启动时自动寻觅本机项目（IDE 近期工作区与常见代码目录）</span>
          </label>
          {autoScanRoots.length > 0 ? (
            <details className="atlas-disclosure pt-0.5">
              <summary
                className="text-[11.5px]"
                style={{ color: "var(--muted)" }}
              >
                当前自动探测目录（{autoScanRoots.length}）
              </summary>
              <ul
                className="mt-1.5 space-y-1 pl-5 font-mono-code text-[11px]"
                style={{ color: "var(--muted)" }}
              >
                {autoScanRoots.map((r) => (
                  <li key={r} className="list-disc break-all">
                    {r}
                  </li>
                ))}
              </ul>
            </details>
          ) : null}
          {scanRoots.length === 0 ? (
            <p className="text-[12px]" style={{ color: "var(--muted)" }}>
              已自动探测 AI 工具、IDE 工作区与常见开发目录；如需补充其他位置的目录可在此添加。
            </p>
          ) : (
            <ul className="space-y-1.5">
              {scanRoots.map((r) => (
                <li
                  key={r.id}
                  className="flex items-center justify-between gap-2 px-2.5 py-1.5"
                  style={{
                    backgroundColor: "var(--bg)",
                    border: "1px solid var(--hairline)",
                  }}
                >
                  <span className="truncate-cell font-mono-code text-[11.5px]">
                    {r.path_display}
                  </span>
                  <button
                    type="button"
                    onClick={() => onRemoveRoot(r.id)}
                    aria-label={`移除 ${r.path_display}`}
                    className="flex h-6 w-6 shrink-0 items-center justify-center hover:bg-[var(--danger-bg)]"
                    style={{ color: "var(--danger-text)" }}
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                </li>
              ))}
            </ul>
          )}
        </section>

        {/* 5. Whitelist & Hardcoded Red-Line Protection (Mole Parity) */}
        <section
          className="space-y-2.5 pt-4"
          style={{ borderTop: "1px solid var(--hairline)" }}
        >
          <div className="flex items-center justify-between">
            <div className="font-semibold">白名单（永远跳过清理）</div>
            <button
              type="button"
              onClick={onAddWhitelistDir}
              className="flex h-7 items-center gap-1.5 px-2.5 text-[12px] font-medium hover:bg-[var(--hover)]"
              style={{
                border: "1px solid var(--hairline-strong)",
                color: "var(--ink)",
              }}
            >
              <Shield className="h-3.5 w-3.5" aria-hidden="true" />
              <span>添加路径</span>
            </button>
          </div>
          {whitelist.length === 0 ? (
            <p className="text-[12px]" style={{ color: "var(--muted)" }}>
              尚未添加自定义白名单；你也可以在深度清理或项目缓存行内一键加入白名单。
            </p>
          ) : (
            <ul className="space-y-1.5">
              {whitelist.map((w) => (
                <li
                  key={w.path_key}
                  className="flex items-center justify-between gap-2 px-2.5 py-1.5"
                  style={{
                    backgroundColor: "var(--bg)",
                    border: "1px solid var(--hairline)",
                  }}
                >
                  <div className="min-w-0 flex-1">
                    <div className="truncate-cell text-[12px] font-medium">
                      {w.label}
                    </div>
                    <div
                      className="truncate-cell font-mono-code text-[11px]"
                      style={{ color: "var(--muted)" }}
                      title={w.display_path}
                    >
                      {w.display_path}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => onRemoveWhitelist(w.path_key)}
                    aria-label={`移出白名单 ${w.display_path}`}
                    className="flex h-6 w-6 shrink-0 items-center justify-center hover:bg-[var(--danger-bg)]"
                    style={{ color: "var(--danger-text)" }}
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                </li>
              ))}
            </ul>
          )}

          {protectedZones.length > 0 ? (
            <details className="atlas-disclosure pt-1">
              <summary
                className="text-[11.5px]"
                style={{ color: "var(--muted)" }}
              >
                内置红线保护目录（不可关闭）
              </summary>
              <ul
                className="mt-1.5 space-y-1 pl-5 text-[11.5px]"
                style={{ color: "var(--muted)" }}
              >
                {protectedZones.map((z) => (
                  <li key={z} className="list-disc">
                    {z}
                  </li>
                ))}
              </ul>
            </details>
          ) : null}
        </section>
      </div>

      <div
        className="flex shrink-0 items-center justify-end gap-2 px-5 py-3"
        style={{
          backgroundColor: "var(--bg)",
          borderTop: "1px solid var(--hairline)",
        }}
      >
        <button
          type="button"
          onClick={() => dialogRef.current?.close()}
          className="h-8 px-3.5 text-[12.5px] font-medium hover:bg-[var(--hover)]"
          style={{
            border: "1px solid var(--hairline-strong)",
            color: "var(--ink)",
          }}
        >
          取消
        </button>
        <button
          type="button"
          disabled={saving}
          onClick={handleSave}
          className="atlas-btn-primary h-8 px-4 text-[12.5px] font-medium"
        >
          {saving ? "保存中…" : "保存设置"}
        </button>
      </div>
    </dialog>
  );
}
