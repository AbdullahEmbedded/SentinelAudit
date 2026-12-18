// apps/web/src/components/ui/Alert.tsx
import React, { HTMLAttributes, useState } from "react";

type Variant = "info" | "success" | "warning" | "critical";

export interface AlertProps extends HTMLAttributes<HTMLDivElement> {
  variant?: Variant;
  dismissible?: boolean;
}

/**
 * Accessible alert component with optional dismissal.
 */
export const Alert = ({
  variant = "info",
  dismissible = false,
  children,
  className = "",
  ...rest
}: AlertProps) => {
  const [visible, setVisible] = useState(true);
  if (!visible) return null;

  const base = "sa-alert";
  const variantClass = `sa-alert-${variant}`;

  return (
    <div role="alert" className={`${base} ${variantClass} ${className}`.trim()} {...rest}>
      {children}
      {dismissible && (
        <button
          type="button"
          className="sa-alert-dismiss"
          aria-label="Dismiss alert"
          onClick={() => setVisible(false)}
        >
          ✕
        </button>
      )}
    </div>
  );
};
