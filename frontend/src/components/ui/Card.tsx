import React from 'react';

interface CardProps extends Omit<React.HTMLAttributes<HTMLDivElement>, 'title'> {
  title?: React.ReactNode;
  subtitle?: string;
  headerAction?: React.ReactNode;
  glow?: 'cyan' | 'purple' | 'red' | 'none';
  variant?: 'default' | 'solid' | 'interactive';
}

export const Card: React.FC<CardProps> = ({
  children,
  title,
  subtitle,
  headerAction,
  glow = 'none',
  variant = 'default',
  className = '',
  ...props
}) => {
  const glowStyles = {
    none: '',
    cyan: 'border-cyan-500/30 shadow-[0_0_20px_rgba(6,182,212,0.12)]',
    purple: 'border-purple-500/30 shadow-[0_0_20px_rgba(168,85,247,0.12)]',
    red: 'border-red-500/30 shadow-[0_0_20px_rgba(239,68,68,0.15)]',
  };

  const variantStyles = {
    default: 'glass-panel',
    solid: 'bg-slate-900/90 border border-slate-800',
    interactive: 'glass-panel glass-panel-hover cursor-pointer',
  };

  return (
    <div
      className={`rounded-xl p-5 ${variantStyles[variant]} ${glowStyles[glow]} ${className}`}
      {...props}
    >
      {(title || headerAction) && (
        <div className="flex items-center justify-between gap-4 mb-4 pb-3 border-b border-slate-800/80">
          <div>
            {typeof title === 'string' ? (
              <h3 className="text-base font-semibold text-slate-100 flex items-center gap-2">
                {title}
              </h3>
            ) : (
              title
            )}
            {subtitle && <p className="text-xs text-slate-400 mt-0.5">{subtitle}</p>}
          </div>
          {headerAction && <div className="flex-shrink-0">{headerAction}</div>}
        </div>
      )}
      {children}
    </div>
  );
};
