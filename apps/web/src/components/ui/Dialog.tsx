import React, { ReactNode, useEffect, useRef } from 'react';
import ReactDOM from 'react-dom';

interface DialogProps {
  isOpen: boolean;
  onClose: () => void;
  title?: string;
  children: ReactNode;
  className?: string;
}

export const Dialog: React.FC<DialogProps> = ({ isOpen, onClose, title, children, className = '' }) => {
  const overlayRef = useRef<HTMLDivElement>(null);
  const dialogRef = useRef<HTMLDivElement>(null);

  // Close on Escape
  useEffect(() => {
    if (!isOpen) return;
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        onClose();
      }
    };
    document.addEventListener('keydown', handleKey);
    return () => document.removeEventListener('keydown', handleKey);
  }, [isOpen, onClose]);

  // Focus trap & restore
  useEffect(() => {
    if (!isOpen) return;
    const previouslyFocused = document.activeElement as HTMLElement | null;
    const focusable = dialogRef.current?.querySelector<HTMLElement>('[autofocus]') || dialogRef.current?.querySelector<HTMLElement>('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])');
    focusable?.focus();
    const trapFocus = (e: FocusEvent) => {
      if (dialogRef.current && !dialogRef.current.contains(e.target as Node)) {
        e.stopPropagation();
        focusable?.focus();
      }
    };
    document.addEventListener('focusin', trapFocus);
    return () => {
      document.removeEventListener('focusin', trapFocus);
      previouslyFocused?.focus();
    };
  }, [isOpen]);

  // Prevent body scroll when open
  useEffect(() => {
    if (isOpen) {
      const original = document.body.style.overflow;
      document.body.style.overflow = 'hidden';
      return () => { document.body.style.overflow = original; };
    }
  }, [isOpen]);

  if (!isOpen) return null;

  return ReactDOM.createPortal(
    <div className={`sa-dialog-overlay ${className}`.trim()} ref={overlayRef} onClick={e => { if (e.target === overlayRef.current) onClose(); }}>
      <div className="sa-dialog" role="dialog" aria-modal="true" aria-labelledby={title ? 'dialog-title' : undefined} ref={dialogRef}>
        {title && <h2 className="sa-dialog-title" id="dialog-title">{title}</h2>}
        <button className="sa-dialog-close" aria-label="Close dialog" onClick={onClose}>×</button>
        <div className="sa-dialog-body">{children}</div>
      </div>
    </div>,
    document.body
  );
};

Dialog.displayName = 'Dialog';
