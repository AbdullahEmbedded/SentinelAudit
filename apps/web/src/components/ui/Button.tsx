import React, { ButtonHTMLAttributes, ReactNode } from 'react';

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  children: ReactNode;
  variant?: 'primary' | 'secondary';
}

export const Button: React.FC<ButtonProps> = ({ children, variant = 'primary', className = '', ...props }) => {
  const baseClass = 'sa-button';
  const variantClass = variant === 'secondary' ? 'sa-button-secondary' : '';
  const classes = `${baseClass} ${variantClass} ${className}`.trim();
  return (
    <button className={classes} {...props}>
      {children}
    </button>
  );
};
