import React, { ReactNode } from "react";

interface CardProps {
  children: ReactNode;
  className?: string;
  padded?: boolean;
}

export const Card: React.FC<CardProps> = ({
  children,
  className = "",
  padded = true,
}) => {
  const classes = `sa-card ${padded ? "sa-card-padded" : ""} ${className}`.trim();
  return <div className={classes}>{children}</div>;
};
