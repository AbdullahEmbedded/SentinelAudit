import React, { InputHTMLAttributes, ForwardedRef, forwardRef, useId } from 'react';

interface InputProps extends InputHTMLAttributes<HTMLInputElement> {
  label?: string;
  error?: string;
  containerClassName?: string;
}

export const Input = forwardRef(({
  label,
  error,
  id,
  containerClassName = '',
  ...props
}: InputProps, ref: ForwardedRef<HTMLInputElement>) => {
  // Generate a stable id if none provided for accessibility linking
  const generatedId = useId();
  const inputId = id ?? generatedId;

  return (
    <div className={`sa-form-group ${containerClassName}`.trim()}>
      {label && (
        <label className="sa-label" htmlFor={inputId}>
          {label}
        </label>
      )}
      <input
        id={inputId}
        ref={ref}
        className={`sa-input ${error ? 'sa-input-error' : ''}`.trim()}
        {...props}
      />
      {error && <div className="sa-input-error-msg" role="alert">{error}</div>}
    </div>
  );
});

Input.displayName = 'Input';