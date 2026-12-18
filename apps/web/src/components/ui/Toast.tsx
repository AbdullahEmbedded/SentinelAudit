// apps/web/src/components/ui/Toast.tsx
import React from "react";

export interface ToastProps {
  id: string;
  message: React.ReactNode;
  onDismiss: (id: string) => void;
}

/** Individual toast component */
export const Toast = ({ id, message, onDismiss }: ToastProps) => (
  <div className="sa-toast" role="status" aria-live="assertive" data-testid="toast">
    <div className="sa-toast-message">{message}</div>
    <button
      type="button"
      className="sa-toast-dismiss"
      aria-label="Dismiss notification"
      onClick={() => onDismiss(id)}
    >
      ✕
    </button>
  </div>
);
