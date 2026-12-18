// apps/web/src/components/ui/LoadingSkeleton.tsx
import React, { HTMLAttributes } from "react";

/**
 * Simple loading skeleton component.
 * Accepts any standard div props (className, style, etc.).
 * Uses a CSS gradient animation that respects prefers-reduced-motion.
 */
export const LoadingSkeleton = ({ className = "", style, ...rest }: HTMLAttributes<HTMLDivElement>) => {
  return (
    <div
      className={`sa-loading-skeleton ${className}`.trim()}
      style={style}
      aria-busy="true"
      aria-label="Loading"
      {...rest}
    />
  );
};
