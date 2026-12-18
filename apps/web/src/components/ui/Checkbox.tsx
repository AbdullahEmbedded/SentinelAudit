import React, { InputHTMLAttributes, ForwardedRef, forwardRef, useId } from 'react';

interface CheckboxProps extends InputHTMLAttributes<HTMLInputElement> {
  label?: string;
  error?: string;
  containerClassName?: string;
}

export const Checkbox = forwardRef(({
  label,
  error,
  id,
  containerClassName = '',
  ...props
}: CheckboxProps, ref: ForwardedRef<HTMLInputElement>) => {
  const generatedId = useId();
  const inputId = id ?? generatedId;

  return (
    <div className={`sa-checkbox-group ${containerClassName}`.trim()}>
      <input
        type="checkbox"
        id={inputId}
        ref={ref}
        className={`sa-checkbox ${error ? 'sa-checkbox-error' : ''}`.trim()}
        {...props}
      />
      {label && (
        <label className="sa-label" htmlFor={inputId}>
          {label}
        </label>
      )}
      {error && <div className="sa-checkbox-error-msg" role="alert">{error}</div>}
    </div>
  );
});

Checkbox.displayName = 'Checkbox';