import { useEffect, useId, useRef, useState } from "react";
import {
  FolderPlus,
  Globe,
  Monitor,
  Moon,
  Shield,
  ShieldCheck,
  Sun,
  Trash2,
  X,
} from "lucide-react";
import { useI18n } from "../i18n";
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
  const { locale, setLocale, t } = useI18n();
  const dialogRef = useRef<HTMLDialogElement>(null);
  const firstControlRef = useRef<HTMLButtonElement>(null);
  const titleId = useId();
  const baseUrlId = useId();
  const apiKeyId = useId();
  const modelId = useId();
  const compactModelId = useId();
  // Always initialize API key input empty and explicitly track user edit intent ("keep" | "replace" | "clear")
  // so unrelated settings saves NEVER re-submit or overwrite an existing DPAPI key (P1-DPAPI).
  const [draft, setDraft] = useState<LlmSettings>({
    ...settings,
    api_key: "",
    permanent_delete: false,
  });
  const [keyIntent, setKeyIntent] = useState<"keep" | "replace" | "clear">(
    "keep",
  );
  const [saveError, setSaveError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    setDraft({ ...settings, api_key: "", permanent_delete: false });
    setKeyIntent("keep");
    setSaveError(null);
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
    setSaveError(null);
    if (keyIntent === "replace" && draft.api_key.trim().length === 0) {
      setSaveError(t("settings.apiKeyBlankError"));
      return;
    }
    setSaving(true);
    try {
      // Never persist sticky permanent_delete = true; strictly enforce explicit keep/replace/clear intent (P1-11 / P1-DPAPI)
      const submittedKey =
        keyIntent === "replace" ? draft.api_key.trim() : "";
      await onSaveSettings({
        ...draft,
        api_key: submittedKey,
        permanent_delete: false,
        api_key_action: keyIntent,
      });
      dialogRef.current?.close();
    } catch (err) {
      setSaveError(String(err));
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
          {t("settings.title")}
        </h1>
        <button
          type="button"
          onClick={() => dialogRef.current?.close()}
          aria-label={t("settings.closeAria")}
          className="flex h-7 w-7 items-center justify-center hover:bg-[var(--hover)]"
          style={{ color: "var(--muted)" }}
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>

      <div className="atlas-scroll flex-1 space-y-6 overflow-y-auto px-5 py-5 text-[12.5px]">
        {/* 1. Language (EN / 中文 persisted to localStorage("repoastra-locale")) */}
        <section className="space-y-2">
          <div className="flex items-center gap-1.5 font-semibold">
            <Globe className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{t("settings.language")}</span>
          </div>
          <div className="grid grid-cols-2 gap-2">
            {(
              [
                { id: "en-US", label: t("settings.langEn") },
                { id: "zh-CN", label: t("settings.langZh") },
              ] as const
            ).map((opt, idx) => {
              const active = locale === opt.id;
              return (
                <button
                  key={opt.id}
                  ref={idx === 0 ? firstControlRef : undefined}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setLocale(opt.id)}
                  className="flex h-9 items-center justify-center px-2 text-[12px] transition-colors hover:bg-[var(--hover)]"
                  style={{
                    backgroundColor: active ? "var(--selected)" : "var(--bg)",
                    border: active
                      ? "1px solid var(--accent)"
                      : "1px solid var(--hairline)",
                    color: active ? "var(--ink)" : "var(--muted)",
                    fontWeight: active ? 500 : 400,
                  }}
                >
                  {opt.label}
                </button>
              );
            })}
          </div>
        </section>

        {/* 2. Appearance */}
        <section
          className="space-y-2 pt-4"
          style={{ borderTop: "1px solid var(--hairline)" }}
        >
          <div className="font-semibold">{t("settings.appearance")}</div>
          <div className="grid grid-cols-3 gap-2">
            {(
              [
                {
                  id: "system",
                  label: t("settings.themeSystem", {
                    current:
                      systemScheme === "dark"
                        ? t("settings.themeDark")
                        : t("settings.themeLight"),
                  }),
                  Icon: Monitor,
                },
                { id: "light", label: t("settings.themeLight"), Icon: Sun },
                { id: "dark", label: t("settings.themeDark"), Icon: Moon },
              ] as const
            ).map(({ id, label, Icon }) => {
              const active = colorSchemePref === id;
              return (
                <button
                  key={id}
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

        {/* 3. AI Model Provider */}
        <section
          className="space-y-3 pt-4"
          style={{ borderTop: "1px solid var(--hairline)" }}
        >
          <div className="font-semibold">{t("settings.aiModel")}</div>
          <div className="grid grid-cols-2 gap-2">
            {(
              [
                {
                  id: "codex_cli",
                  title: t("settings.codexTitle"),
                  desc: t("settings.codexDesc"),
                },
                {
                  id: "openai_compat",
                  title: t("settings.openaiTitle"),
                  desc: t("settings.openaiDesc"),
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
                  {t("settings.baseUrl")}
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
                <div className="mb-1 flex items-center justify-between gap-2">
                  <label
                    htmlFor={apiKeyId}
                    className="block text-[11.5px]"
                    style={{ color: "var(--muted)" }}
                  >
                    {t("settings.apiKey")}
                  </label>
                  {settings.has_stored_api_key && keyIntent !== "clear" ? (
                    <button
                      type="button"
                      onClick={() => {
                        setKeyIntent("clear");
                        setSaveError(null);
                        setDraft((d) => ({ ...d, api_key: "" }));
                      }}
                      className="text-[11px] hover:underline"
                      style={{ color: "var(--danger-text)" }}
                    >
                      {t("settings.clearApiKey")}
                    </button>
                  ) : null}
                </div>
                <input
                  id={apiKeyId}
                  type="password"
                  value={draft.api_key}
                  onChange={(e) => {
                    const val = e.target.value;
                    setSaveError(null);
                    setKeyIntent(val.length === 0 ? "keep" : "replace");
                    setDraft((d) => ({ ...d, api_key: val }));
                  }}
                  placeholder={
                    keyIntent === "clear"
                      ? t("settings.apiKeyWillClear")
                      : settings.has_stored_api_key
                        ? t("settings.apiKeyStoredPlaceholder")
                        : "sk-..."
                  }
                  className="font-mono-code h-8 w-full px-2.5 text-[12px]"
                  style={{
                    backgroundColor: "var(--bg)",
                    border: "1px solid var(--hairline-strong)",
                    color: "var(--ink)",
                  }}
                />
                {saveError ? (
                  <p
                    role="alert"
                    className="mt-1 text-[11.5px]"
                    style={{ color: "var(--danger-text)" }}
                  >
                    {saveError}
                  </p>
                ) : null}
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label
                    htmlFor={modelId}
                    className="mb-1 block text-[11.5px]"
                    style={{ color: "var(--muted)" }}
                  >
                    {t("settings.primaryModel")}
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
                    {t("settings.compactModel")}
                  </label>
                  <input
                    id={compactModelId}
                    type="text"
                    value={draft.compact_model}
                    onChange={(e) =>
                      setDraft((d) => ({ ...d, compact_model: e.target.value }))
                    }
                    placeholder={t("settings.compactPlaceholder")}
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

        {/* 4. Safe Deletion Policy (NO sticky permanent_delete footgun!) & Tray Behavior */}
        <section
          className="space-y-2.5 pt-4"
          style={{ borderTop: "1px solid var(--hairline)" }}
        >
          <div className="font-semibold">{t("settings.behavior")}</div>
          <div
            className="flex items-start gap-2 px-3 py-2 text-[11.5px] leading-relaxed"
            style={{
              backgroundColor: "var(--safe-bg)",
              color: "var(--safe-text)",
            }}
          >
            <ShieldCheck
              className="mt-0.5 h-3.5 w-3.5 shrink-0"
              aria-hidden="true"
            />
            <span>{t("settings.recyclePolicy")}</span>
          </div>
          <label className="flex cursor-pointer items-center gap-2 text-[12.5px]">
            <input
              type="checkbox"
              checked={Boolean(draft.minimize_to_tray)}
              onChange={(e) =>
                setDraft((d) => ({ ...d, minimize_to_tray: e.target.checked }))
              }
            />
            <span>{t("settings.minimizeTray")}</span>
          </label>
        </section>

        {/* 5. Project Auto-Discovery & Disk Scan Roots */}
        <section
          className="space-y-2.5 pt-4"
          style={{ borderTop: "1px solid var(--hairline)" }}
        >
          <div className="flex items-center justify-between">
            <div className="font-semibold">{t("settings.discovery")}</div>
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
              <span>{t("settings.addDir")}</span>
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
            <span>{t("settings.autoDiscover")}</span>
          </label>
          {autoScanRoots.length > 0 ? (
            <details className="atlas-disclosure pt-0.5">
              <summary
                className="text-[11.5px]"
                style={{ color: "var(--muted)" }}
              >
                {t("settings.autoRootsCount", { count: autoScanRoots.length })}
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
              {t("settings.noCustomRoots")}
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
                    aria-label={r.path_display}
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

        {/* 6. Whitelist & Hardcoded Red-Line Protection */}
        <section
          className="space-y-2.5 pt-4"
          style={{ borderTop: "1px solid var(--hairline)" }}
        >
          <div className="flex items-center justify-between">
            <div className="font-semibold">{t("settings.whitelistTitle")}</div>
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
              <span>{t("settings.addPath")}</span>
            </button>
          </div>
          {whitelist.length === 0 ? (
            <p className="text-[12px]" style={{ color: "var(--muted)" }}>
              {t("settings.noWhitelist")}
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
                    aria-label={w.display_path}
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
                {t("settings.redlinesDisclosure")}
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
          {t("common.cancel")}
        </button>
        <button
          type="button"
          disabled={saving}
          onClick={handleSave}
          className="atlas-btn-primary h-8 px-4 text-[12.5px] font-medium"
        >
          {saving ? t("common.saving") : t("settings.saveBtn")}
        </button>
      </div>
    </dialog>
  );
}
