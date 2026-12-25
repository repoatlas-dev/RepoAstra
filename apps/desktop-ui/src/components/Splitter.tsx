import { useRef, useState } from "react";

interface SplitterProps {
  /** Direct DOM ref to the resizable pane so pointermove updates width at 60fps without React re-renders. */
  targetRef: React.RefObject<HTMLElement | null>;
  side: "left" | "right";
  minWidth: number;
  getMaxWidth: () => number;
  onCommitWidth: (width: number) => void;
  ariaLabel: string;
}

export function Splitter({
  targetRef,
  side,
  minWidth,
  getMaxWidth,
  onCommitWidth,
  ariaLabel,
}: SplitterProps) {
  const [dragging, setDragging] = useState(false);
  const startXRef = useRef(0);
  const startWidthRef = useRef(0);
  const latestWidthRef = useRef(0);
  const rafRef = useRef<number | null>(null);

  const clamp = (w: number) => Math.max(minWidth, Math.min(getMaxWidth(), Math.round(w)));

  const onPointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    const el = targetRef.current;
    if (!el) return;
    e.preventDefault();
    e.currentTarget.setPointerCapture(e.pointerId);
    startXRef.current = e.clientX;
    startWidthRef.current = el.getBoundingClientRect().width;
    latestWidthRef.current = startWidthRef.current;
    setDragging(true);
    document.body.style.cursor = "col-resize";
    document.body.style.userSelect = "none";
  };

  const onPointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (!dragging) return;
    const dx = e.clientX - startXRef.current;
    const next = clamp(side === "left" ? startWidthRef.current + dx : startWidthRef.current - dx);
    latestWidthRef.current = next;
    if (rafRef.current == null) {
      rafRef.current = requestAnimationFrame(() => {
        rafRef.current = null;
        if (targetRef.current) {
          targetRef.current.style.width = `${latestWidthRef.current}px`;
        }
      });
    }
  };

  const finishDrag = (e: React.PointerEvent<HTMLDivElement>) => {
    if (!dragging) return;
    if (rafRef.current != null) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }
    if (e.currentTarget.hasPointerCapture(e.pointerId)) {
      e.currentTarget.releasePointerCapture(e.pointerId);
    }
    setDragging(false);
    document.body.style.cursor = "";
    document.body.style.userSelect = "";
    onCommitWidth(latestWidthRef.current);
  };

  const onKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const el = targetRef.current;
    if (!el) return;
    const step = e.shiftKey ? 40 : 16;
    const cur = el.getBoundingClientRect().width;
    if (e.key === "ArrowLeft") {
      e.preventDefault();
      const next = clamp(side === "left" ? cur - step : cur + step);
      el.style.width = `${next}px`;
      onCommitWidth(next);
    } else if (e.key === "ArrowRight") {
      e.preventDefault();
      const next = clamp(side === "left" ? cur + step : cur - step);
      el.style.width = `${next}px`;
      onCommitWidth(next);
    }
  };

  return (
    <div
      role="separator"
      tabIndex={0}
      aria-orientation="vertical"
      aria-label={ariaLabel}
      data-dragging={dragging ? "true" : "false"}
      className="atlas-splitter"
      onPointerDown={onPointerDown}
      onPointerMove={onPointerMove}
      onPointerUp={finishDrag}
      onPointerCancel={finishDrag}
      onKeyDown={onKeyDown}
    />
  );
}
