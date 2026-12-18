import React, { HTMLAttributes, useId } from 'react';

interface ProgressBarProps extends HTMLAttributes<HTMLDivElement> {
  /** Current progress value (0 - max) */
  value: number;
  /** Maximum value, defaults to 100 */
  max?: number;
  /** Optional label displayed inside the bar */
  label?: string;
  /** Optional class name for custom styling */
  className?: string;
}

export const ProgressBar: React.FC<ProgressBarProps> = ({
  value,
  max = 100,
  label,
  className = '',
  ...rest
}) => {
  const percent = Math.max(0, Math.min(100, (value / max) * 100));
  const id = useId();
  const barId = `${id}-bar`;
  const labelId = `${id}-label`;

  return (
    <div
      id={barId}
      className={`sa-progress-bar ${className}`.trim()}
      role="progressbar"
      aria-valuenow={value}
      aria-valuemin={0}
      aria-valuemax={max}
      aria-labelledby={label ? labelId : undefined}
      {...rest}
    >
      <div
        className="sa-progress-bar-inner"
        style={{ width: `${percent}%` }}
      />
      {label && (
        <span id={labelId} className="sa-progress-bar-label">
          {label}
        </span>
      )}
    </div>
  );
};

ProgressBar.displayName = 'ProgressBar';
