import React from "react";

export function GlassCard({ children, strong = false, className = "", as: Tag = "section", ...rest }) {
  const baseClass = strong ? "glass-card-strong" : "glass-card";
  const merged = className ? `${baseClass} ${className}` : baseClass;
  return (
    <Tag className={merged} {...rest}>
      {children}
    </Tag>
  );
}

