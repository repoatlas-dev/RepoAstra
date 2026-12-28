import { useEffect, useId, useRef, useState } from "react";
import { AlertTriangle, Loader2, Trash2, X } from "lucide-react";
import { useI18n } from "../i18n";
import type {
  DeleteProjectOptions,
  ProjectWorkspaceDetail,
  WorkspaceProjectSummary,
} from "../types/atlas";

interface DeleteProjectDialogProps {
  target: WorkspaceProjectSummary | null;
  detail: ProjectWorkspaceDetail | null;
  deleting: boolean;
  onClose: () => void;
  onConfirm: (projectId: string, options: DeleteProjectOptions) => Promise<void>;
}

export function DeleteProjectDialog({
  target,
  detail,
  deleting,
  onClose,
  onConfirm,
}: DeleteProjectDialogProps) {
  const { t } = useI18n();
  const dialogRef = useRef<HTMLDialogElement>(null);
  const cancelBtnRef = useRef<HTMLButtonElement>(null);
  const titleId = useId();
  const [deleteDir, setDeleteDir] = useState(true);
  // Explicit opt-in for attached clones (never auto-selected so dirty/unverified clones cannot be deleted accidentally!)
  const [deleteClones, setDeleteClones] = useState(false);
  const [deleteConvs, setDeleteConvs] = useState(false);
  // Non-sticky one-time permanent delete option — always resets to false!
  const [oneTimePermanent, setOneTimePermanent] = useState(false);
  const [showSpinner, setShowSpinner] = useState(false);

  const open = target !== null;

  useEffect(() => {
    setOneTimePermanent(false);
    if (!target) return;
    setDeleteDir(true);
    setDeleteClones(false);
    setDeleteConvs(false);
  }, [target]);

  useEffect(() => {
    if (!deleting) {
      setShowSpinner(false);
      return;
    }
    const timer = window.setTimeout(() => setShowSpinner(true), 200);
    return () => window.clearTimeout(timer);
  }, [deleting]);

  useEffect(() => {
    const dlg = dialogRef.current;
    if (!dlg) return;
    if (open && !dlg.open) {
      dlg.showModal();
      cancelBtnRef.current?.focus();
    } else if (!open && dlg.open) {
      dlg.close();
    }
  }, [open]);

  const matchingDetail =
    detail && target && detail.summary.project.id === target.project.id
      ? detail
      : null;
  const dirtyCount =
    (matchingDetail?.health.checkout_health?.dirty_tracked_count ?? 0) +
    (matchingDetail?.health.checkout_health?.untracked_count ?? 0);
  const noRemote =
    matchingDetail !== null && !matchingDetail.gh_status.has_origin;
  const riskyClonesCount = (matchingDetail?.clones ?? []).filter(
    (c) => c.safe_to_auto_select !== true || c.is_clean_git !== true,
  ).length;
  const riskUnverified = target !== null && matchingDetail === null;

  const willDeleteClones =
    deleteClones && (target?.attached_clone_count ?? 0) > 0;
  const willDeleteConvs =
    deleteConvs && (target?.top_conversation_count ?? 0) > 0;
  const hasFsDelete = deleteDir || willDeleteClones;

  // Reset one-time permanent authorization whenever deletion scope or risk verification state changes (P1-02)!
  useEffect(() => {
    setOneTimePermanent(false);
  }, [deleteDir, willDeleteClones, willDeleteConvs, riskUnverified]);

  const canSubmit = hasFsDelete || willDeleteConvs;
  const effectivePermanent = !riskUnverified && hasFsDelete && oneTimePermanent;
  const actionLabel = !hasFsDelete && willDeleteConvs
    ? t("delProj.actionDeleteConvs")
    : effectivePermanent
      ? t("delProj.actionPermanent")
      : t("delProj.actionRecycle");

  const handleConfirm = async () => {
    if (!target || !canSubmit || deleting) return;
    const perm = effectivePermanent;
    setOneTimePermanent(false);
    await onConfirm(target.project.id, {
      delete_directory: deleteDir,
      delete_attached_clones: willDeleteClones,
      delete_conversations: willDeleteConvs,
      permanent_delete: perm,
    });
  };

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby={titleId}
      onClose={() => {
        setOneTimePermanent(false);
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
        <div className="flex min-w-0 items-center gap-2">
          <Trash2
            className="h-4 w-4 shrink-0"
            style={{ color: "var(--danger-text)" }}
            aria-hidden="true"
          />
          <h1 id={titleId} className="truncate-cell text-[14.5px] font-semibold">
            {t("delProj.title", { name: target?.project.name ?? "" })}
          </h1>
        </div>
        <button
          type="button"
          onClick={() => dialogRef.current?.close()}
          aria-label={t("delProj.closeAria")}
          className="flex h-7 w-7 shrink-0 items-center justify-center hover:bg-[var(--hover)]"
          style={{ color: "var(--muted)" }}
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>

      {target ? (
        <div className="atlas-scroll flex-1 space-y-4 overflow-y-auto px-5 py-4 text-[13px]">
          <div className="space-y-1">
            <div className="text-[11.5px]" style={{ color: "var(--muted)" }}>
              {t("delProj.localDir")}
            </div>
            <div
              className="font-mono-code break-all px-3 py-2 text-[12px]"
              style={{
                backgroundColor: "var(--bg)",
                border: "1px solid var(--hairline)",
              }}
            >
              {target.project.display_path || t("delProj.noPath")}
            </div>
          </div>

          {dirtyCount > 0 ||
          noRemote ||
          riskyClonesCount > 0 ||
          riskUnverified ||
          willDeleteConvs ||
          effectivePermanent ? (
            <div
              className="flex items-start gap-2.5 px-3 py-2.5 text-[12px]"
              style={{
                backgroundColor: "var(--danger-bg)",
                color: "var(--danger-text)",
              }}
            >
              <AlertTriangle
                className="mt-0.5 h-4 w-4 shrink-0"
                aria-hidden="true"
              />
              <div className="space-y-0.5">
                {effectivePermanent ? <div>{t("delProj.warnPerm")}</div> : null}
                {willDeleteConvs ? (
                  <div>{t("studio.confirmNonRecyclableNote")}</div>
                ) : null}
                {riskUnverified ? (
                  <div>{t("delProj.unknownRisk")}</div>
                ) : null}
                {dirtyCount > 0 ? (
                  <div>{t("delProj.warnDirty", { count: dirtyCount })}</div>
                ) : null}
                {riskyClonesCount > 0 ? (
                  <div>
                    {t("delProj.warnDirtyClones", {
                      count: riskyClonesCount,
                    })}
                  </div>
                ) : null}
                {noRemote ? <div>{t("delProj.warnNoRemote")}</div> : null}
              </div>
            </div>
          ) : null}

          <fieldset className="space-y-2.5 border-0 p-0">
            <legend
              className="mb-1 text-[11.5px] font-medium"
              style={{ color: "var(--muted)" }}
            >
              {t("delProj.scopeLegend")}
            </legend>

            <label className="flex cursor-pointer items-start gap-2.5">
              <input
                type="checkbox"
                checked={deleteDir}
                onChange={(e) => setDeleteDir(e.target.checked)}
                className="mt-1 h-3.5 w-3.5 shrink-0 cursor-pointer"
              />
              <span className="leading-snug">
                {t("delProj.deleteDir")}
                <span
                  className="ml-1.5 text-[11.5px]"
                  style={{ color: "var(--muted)" }}
                >
                  {oneTimePermanent
                    ? t("studio.verbPermanent")
                    : t("studio.verbRecycle")}
                </span>
              </span>
            </label>

            {target.attached_clone_count > 0 ? (
              <label className="flex cursor-pointer items-start gap-2.5">
                <input
                  type="checkbox"
                  checked={deleteClones}
                  onChange={(e) => setDeleteClones(e.target.checked)}
                  className="mt-1 h-3.5 w-3.5 shrink-0 cursor-pointer"
                />
                <span className="leading-snug">
                  {t("delProj.deleteClones", {
                    count: target.attached_clone_count,
                  })}
                </span>
              </label>
            ) : null}

            {target.top_conversation_count > 0 ? (
              <label className="flex cursor-pointer items-start gap-2.5">
                <input
                  type="checkbox"
                  checked={deleteConvs}
                  onChange={(e) => setDeleteConvs(e.target.checked)}
                  className="mt-1 h-3.5 w-3.5 shrink-0 cursor-pointer"
                />
                <span className="leading-snug">
                  {t("delProj.deleteConvs", {
                    count: target.top_conversation_count,
                  })}
                  <span
                    className="ml-1.5 text-[11.5px]"
                    style={{ color: "var(--muted)" }}
                  >
                    {t("delProj.skipActiveConvs")}
                  </span>
                </span>
              </label>
            ) : null}

            {/* Non-sticky one-time permanent delete option (only for filesystem targets & once risk details are verified) */}
            {hasFsDelete ? (
              <label
                className={`mt-2 flex items-start gap-2.5 pt-2.5 text-[12px] ${
                  riskUnverified ? "cursor-not-allowed opacity-50" : "cursor-pointer"
                }`}
                style={{
                  borderTop: "1px solid var(--hairline)",
                  color: effectivePermanent ? "var(--danger-text)" : "var(--muted)",
                }}
              >
                <input
                  type="checkbox"
                  disabled={riskUnverified}
                  checked={effectivePermanent}
                  onChange={(e) => setOneTimePermanent(e.target.checked)}
                  className="mt-0.5 h-3.5 w-3.5 shrink-0 cursor-pointer"
                />
                <span>{t("common.permanentOneTime")}</span>
              </label>
            ) : null}
          </fieldset>
        </div>
      ) : null}

      <div
        className="flex shrink-0 items-center justify-end gap-2 px-5 py-3"
        style={{
          backgroundColor: "var(--bg)",
          borderTop: "1px solid var(--hairline)",
        }}
      >
        <button
          ref={cancelBtnRef}
          type="button"
          disabled={deleting}
          onClick={() => dialogRef.current?.close()}
          className="h-8 px-3.5 text-[12.5px] font-medium transition-colors hover:bg-[var(--hover)]"
          style={{
            border: "1px solid var(--hairline-strong)",
            color: "var(--ink)",
          }}
        >
          {t("common.cancel")}
        </button>
        <button
          type="button"
          disabled={!canSubmit || deleting}
          onClick={handleConfirm}
          className="inline-flex h-8 min-w-[132px] items-center justify-center gap-1.5 px-3.5 text-[12.5px] font-medium text-white transition-opacity disabled:opacity-40"
          style={{ backgroundColor: "var(--danger-solid)" }}
        >
          {showSpinner ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
          ) : null}
          <span>{actionLabel}</span>
        </button>
      </div>
    </dialog>
  );
}
