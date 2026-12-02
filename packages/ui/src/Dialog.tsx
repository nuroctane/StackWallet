import {
  useEffect,
  useId,
  useRef,
  type HTMLAttributes,
  type MouseEvent,
  type ReactNode,
  type SyntheticEvent,
} from 'react';

export interface DialogProps extends Omit<HTMLAttributes<HTMLDialogElement>, 'title'> {
  open: boolean;
  onClose: () => void;
  title?: ReactNode;
  meta?: ReactNode;
  /** Tailwind width class; defaults to a 480px sheet that shrinks on narrow viewports. */
  width?: string;
}

/**
 * Thin wrapper over the native `<dialog>`: the platform supplies the top layer,
 * focus trapping, Escape handling and `inert` on the rest of the page. Children
 * mount only while open so form state resets between uses.
 */
export function Dialog({
  open,
  onClose,
  title,
  meta,
  width = 'w-[min(92vw,480px)]',
  className = '',
  children,
  'aria-label': ariaLabel,
  'aria-labelledby': labelledBy,
  onPointerDown,
  ...rest
}: DialogProps) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  const backdropPressed = useRef(false);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    if (open && !el.open) el.showModal();
    else if (!open && el.open) el.close();
  }, [open]);

  // The ::backdrop has no DOM node, so a click on it reports the <dialog> as
  // target. Clicks on disabled controls or padding do too; only coordinates
  // outside the dialog's box are a real backdrop click.
  const isBackdrop = (e: MouseEvent<HTMLDialogElement>) => {
    if (e.target !== e.currentTarget) return false;
    const r = e.currentTarget.getBoundingClientRect();
    return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
  };
  const handleClose = (_e: SyntheticEvent<HTMLDialogElement>) => {
    if (open) onClose();
  };

  return (
    <dialog
      ref={ref}
      aria-label={ariaLabel}
      aria-labelledby={labelledBy ?? (title && !ariaLabel ? titleId : undefined)}
      onPointerDown={(e) => {
        backdropPressed.current = isBackdrop(e);
        onPointerDown?.(e);
      }}
      onClick={(e) => {
        const dismiss = backdropPressed.current && isBackdrop(e);
        backdropPressed.current = false;
        if (dismiss) onClose();
      }}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onClose={handleClose}
      className={`sw-dialog sw-glass m-auto flex-col p-0 text-ink open:flex ${width} ${className}`}
      {...rest}
    >
      {open && (
        <>
          {(title || meta) && (
            <header className="flex min-h-12 flex-wrap items-center gap-x-4 gap-y-1 border-b border-edge py-2 pr-14 pl-4">
              {title && (
                <h2 id={titleId} className="text-[13px] font-semibold wrap-anywhere text-ink">
                  {title}
                </h2>
              )}
              {meta && <div className="text-[11px] wrap-anywhere text-muted">{meta}</div>}
            </header>
          )}
          <div className="min-h-0 flex-1 overflow-auto overscroll-contain">{children}</div>
          {(title || meta) && (
            <button
              type="button"
              aria-label="Close dialog"
              className="sw-dialog-close absolute top-0.5 right-1 grid size-11 place-items-center rounded-[var(--sw-radius-sm)] text-lg text-muted hover:bg-hover hover:text-ink focus-visible:-outline-offset-2"
              onClick={onClose}
            >
              <span aria-hidden="true">×</span>
            </button>
          )}
        </>
      )}
    </dialog>
  );
}
