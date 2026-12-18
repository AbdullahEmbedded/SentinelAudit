import React, { ReactNode, useEffect, useState, useRef } from 'react';
import ReactDOM from 'react-dom';

interface TooltipProps {
  /** Tooltip content */
  content: ReactNode;
  /** Placement relative to the trigger element */
  placement?: 'top' | 'bottom' | 'left' | 'right';
  /** Child element that triggers the tooltip */
  children: ReactNode;
  /** Optional additional class name */
  className?: string;
}

export const Tooltip: React.FC<TooltipProps> = ({
  content,
  placement = 'top',
  children,
  className = '',
  ...rest
}) => {
  const [visible, setVisible] = useState(false);
  const triggerRef = useRef<HTMLElement>(null);
  const tooltipRef = useRef<HTMLDivElement>(null);

  // Show/hide handlers
  const show = () => setVisible(true);
  const hide = () => setVisible(false);

  // Position tooltip when visible
  useEffect(() => {
    if (!visible) return;
    const trigger = triggerRef.current;
    const tooltip = tooltipRef.current;
    if (!trigger || !tooltip) return;
    const rect = trigger.getBoundingClientRect();
    const tooltipRect = tooltip.getBoundingClientRect();
    let top = 0;
    let left = 0;
    switch (placement) {
      case 'bottom':
        top = rect.bottom + 4;
        left = rect.left + rect.width / 2 - tooltipRect.width / 2;
        break;
      case 'left':
        top = rect.top + rect.height / 2 - tooltipRect.height / 2;
        left = rect.left - tooltipRect.width - 4;
        break;
      case 'right':
        top = rect.top + rect.height / 2 - tooltipRect.height / 2;
        left = rect.right + 4;
        break;
      case 'top':
      default:
        top = rect.top - tooltipRect.height - 4;
        left = rect.left + rect.width / 2 - tooltipRect.width / 2;
        break;
    }
    tooltip.style.top = `${Math.max(0, top)}px`;
    tooltip.style.left = `${Math.max(0, left)}px`;
  }, [visible, placement]);

  // Ensure keyboard accessibility by attaching events to a wrapper span
  return (
    <>
      <span
        ref={triggerRef as any}
        onMouseEnter={show}
        onMouseLeave={hide}
        onFocus={show}
        onBlur={hide}
        tabIndex={0}
        aria-describedby={visible ? 'tooltip' : undefined}
        className="sa-tooltip-trigger"
      >
        {children}
      </span>
      {visible &&
        ReactDOM.createPortal(
          <div
            id="tooltip"
            role="tooltip"
            ref={tooltipRef}
            className={`sa-tooltip sa-tooltip-${placement} ${className}`.trim()}
            {...rest}
          >
            {content}
          </div>,
          document.body,
        )}
    </>
  );
};

Tooltip.displayName = 'Tooltip';
