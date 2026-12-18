import React, { ReactNode } from "react";

type Severity = "critical" | "high" | "medium" | "low" | "info";

interface BadgeProps {
  text: string;
  severity?: Severity;
  className?: string;
}

const severityMap: Record<Severity, string> = {
  critical: "sa-badge-critical",
  high: "sa-badge-high",
  medium: "sa-badge-medium",
  low: "sa-badge-low",
  info: "sa-badge-info",
};

export const Badge: React.FC<BadgeProps> = ({
  text,
  severity = "info",
  className = "",
}) => {
  const classes = `sa-badge ${severityMap[severity]} ${className}`.trim();
  return <span className={classes}>{text}</span>;
};
