import React, { ReactNode, SelectHTMLAttributes, ForwardedRef, forwardRef, useId } from "react";

interface SelectProps extends SelectHTMLAttributes<HTMLSelectElement> {
  label?: string;
  error?: string;
  children: ReactNode;
  className?: string;
  id?: string;
}

export const Select = forwardRef(({
  label,
  error,
  className = "",
  children,
  id,
  ...props
}: SelectProps, ref: ForwardedRef<HTMLSelectElement>) => {
  const generatedId = useId();
  const selectId = id ?? generatedId;

  return (
    <div className={`sa-select-group ${className}`.trim()}>
      {label && (
        <label className="sa-select-label" htmlFor={selectId}>
          {label}
        </label>
      )}
      <select
        id={selectId}
        ref={ref}
        className={`sa-select ${error ? "sa-select-error" : ""}`}
        {...props}
      >
        {children}
      </select>
      {error && <div className="sa-select-error-msg" role="alert">{error}</div>}
    </div>
  );
});

Select.displayName = "Select";
