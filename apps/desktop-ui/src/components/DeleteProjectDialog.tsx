import { useEffect, useId, useRef, useState } from "react";
import { AlertTriangle, Loader2, Trash2, X } from "lucide-react";
import type {
  DeleteProjectOptions,
  ProjectWorkspaceDetail,
  WorkspaceProjectSummary,
} from "../types/atlas";

interface DeleteProjectDialogProps {
  target: WorkspaceProjectSummary | null;
  detail: ProjectWorkspaceDetail | null;
  permanentDelete: boolean;
  deleting: boolean;
  onClose: () => void;
  onConfirm: (projectId: string, options: DeleteProjectOptions) => Promise<void>;
}

export function DeleteProjectDialog({
  target,
  detail,
  permanentDelete,
  deleting,
  onClose,
  onConfirm,
}: DeleteProjectDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const cancelBtnRef = useRef<HTMLButtonElement>(null);
  const titleId = useId();
  const [deleteDir, setDeleteDir] = useState(true);
  const [deleteClones, setDeleteClones] = useState(true);
  const [deleteConvs, setDeleteConvs] = useState(false);
  const [showSpinner, setShowSpinner] = useState(false);

  const open = target !== null;

  useEffect(() => {
    if (!target) return;
    setDeleteDir(true);
    setDeleteClones(target.attached_clone_count > 0);
    setDeleteConvs(false);
  }, [target]);

  // 200ms anti-flash spinner delay per optical-frontend-design
  useEffect(() => {
    if (!deleting) {
      setShowSpinner(false);
      return;
    }
    const t = window.setTimeout(() => setShowSpinner(true), 200);
    return () => window.clearTimeout(t);
  }, [deleting]);

  useEffect(() => {
    const dlg = dialogRef.current;
    if (!dlg) return;
    if (open && !dlg.open) {
      dlg.showModal();
      // React strips `autoFocus` from the HTML attribute; explicitly focus the safe Cancel action per `dialog` guidance.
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

  const canSubmit = deleteDir || deleteClones || deleteConvs;
  const actionLabel = permanentDelete
    ? "永久删除项目"
    : "移入回收站并删除";

  const handleConfirm = async () => {
    if (!target || !canSubmit || deleting) return;
    await onConfirm(target.project.id, {
      delete_directory: deleteDir,
      delete_attached_clones: deleteClones && target.attached_clone_count > 0,
      delete_conversations: deleteConvs && target.top_conversation_count > 0,
      permanent_delete: permanentDelete,
    });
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
        <div className="flex min-w-0 items-center gap-2">
          <Trash2
            className="h-4 w-4 shrink-0"
            style={{ color: "var(--danger-text)" }}
            aria-hidden="true"
          />
          <h1 id={titleId} className="truncate-cell text-[14.5px] font-semibold">
            删除项目「{target?.project.name ?? ""}」
          </h1>
        </div>
        <button
          type="button"
          onClick={() => dialogRef.current?.close()}
          aria-label="关闭确认窗口"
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
              本地目录
            </div>
            <div
              className="font-mono-code break-all px-3 py-2 text-[12px]"
              style={{
                backgroundColor: "var(--bg)",
                border: "1px solid var(--hairline)",
              }}
            >
              {target.project.display_path || "无本地目录路径"}
            </div>
          </div>

          {dirtyCount > 0 || noRemote || permanentDelete ? (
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
                {permanentDelete ? (
                  <div>当前已开启永久删除，删除后无法从回收站恢复。</div>
                ) : null}
                {dirtyCount > 0 ? (
                  <div>工作区存在 {dirtyCount} 个未提交或未跟踪文件。</div>
                ) : null}
                {noRemote ? <div>尚未绑定 Git 远端仓库。</div> : null}
              </div>
            </div>
          ) : null}

          <fieldset className="space-y-2.5 border-0 p-0">
            <legend
              className="mb-1 text-[11.5px] font-medium"
              style={{ color: "var(--muted)" }}
            >
              删除范围（不留额外备份）
            </legend>

            <label className="flex cursor-pointer items-start gap-2.5">
              <input
                type="checkbox"
                checked={deleteDir}
                onChange={(e) => setDeleteDir(e.target.checked)}
                className="mt-1 h-3.5 w-3.5 shrink-0 cursor-pointer"
              />
              <span className="leading-snug">
                删除本地项目目录
                <span
                  className="ml-1.5 text-[11.5px]"
                  style={{ color: "var(--muted)" }}
                >
                  {permanentDelete ? "直接永久删除" : "移入 Windows 回收站"}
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
                  同时删除 {target.attached_clone_count} 个附属临时副本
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
                  同时清理 {target.top_conversation_count} 条关联 AI 对话记录
                  <span
                    className="ml-1.5 text-[11.5px]"
                    style={{ color: "var(--muted)" }}
                  >
                    自动跳过活跃对话
                  </span>
                </span>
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
          取消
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
