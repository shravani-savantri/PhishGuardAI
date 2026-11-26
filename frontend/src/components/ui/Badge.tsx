import React from 'react';
import type { RiskLevel, Verdict, AnalysisType } from '../../types';

interface BadgeProps {
  children?: React.ReactNode;
  variant?: 'default' | 'high' | 'medium' | 'low' | 'cyber' | 'purple' | 'neutral';
  className?: string;
  dot?: boolean;
}

export const Badge: React.FC<BadgeProps> = ({
  children,
  variant = 'default',
  className = '',
  dot = false,
}) => {
  const variantStyles = {
    default: 'bg-slate-800/80 text-slate-300 border-slate-700/60',
    high: 'bg-red-950/60 text-red-400 border-red-800/60 shadow-[0_0_12px_rgba(239,68,68,0.2)]',
    medium: 'bg-amber-950/60 text-amber-300 border-amber-800/60 shadow-[0_0_12px_rgba(245,158,11,0.2)]',
    low: 'bg-emerald-950/60 text-emerald-300 border-emerald-800/60 shadow-[0_0_12px_rgba(16,185,129,0.2)]',
    cyber: 'bg-cyan-950/60 text-cyan-300 border-cyan-800/60 shadow-[0_0_12px_rgba(6,182,212,0.2)]',
    purple: 'bg-purple-950/60 text-purple-300 border-purple-800/60 shadow-[0_0_12px_rgba(168,85,247,0.2)]',
    neutral: 'bg-slate-900/90 text-slate-400 border-slate-800',
  };

  const dotColors = {
    default: 'bg-slate-400',
    high: 'bg-red-500 animate-pulse',
    medium: 'bg-amber-400',
    low: 'bg-emerald-400',
    cyber: 'bg-cyan-400',
    purple: 'bg-purple-400',
    neutral: 'bg-slate-500',
  };

  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-medium border backdrop-blur-sm transition-all ${variantStyles[variant]} ${className}`}
    >
      {dot && <span className={`w-1.5 h-1.5 rounded-full ${dotColors[variant]}`} />}
      {children}
    </span>
  );
};

export const RiskBadge: React.FC<{ risk: RiskLevel | string; className?: string }> = ({
  risk,
  className,
}) => {
  const normalized = risk.toLowerCase();
  if (normalized === 'critical') {
    return (
      <Badge variant="high" dot className={className}>
        Critical Risk
      </Badge>
    );
  }
  if (normalized === 'high') {
    return (
      <Badge variant="high" dot className={className}>
        High Risk
      </Badge>
    );
  }
  if (normalized === 'medium' || normalized === 'moderate') {
    return (
      <Badge variant="medium" dot className={className}>
        {normalized === 'moderate' ? 'Moderate Risk' : 'Medium Risk'}
      </Badge>
    );
  }
  return (
    <Badge variant="low" dot className={className}>
      Low Risk
    </Badge>
  );
};

export const VerdictBadge: React.FC<{ verdict: Verdict | string; className?: string }> = ({
  verdict,
  className,
}) => {
  const norm = verdict.toLowerCase();
  if (norm.includes('critical')) {
    return (
      <Badge variant="high" dot className={className}>
        CRITICAL RISK
      </Badge>
    );
  }
  if (norm === 'malicious' || norm.includes('high')) {
    return (
      <Badge variant="high" dot className={className}>
        {norm.includes('high') ? 'HIGH RISK' : 'MALICIOUS'}
      </Badge>
    );
  }
  if (norm === 'suspicious') {
    return (
      <Badge variant="medium" dot className={className}>
        SUSPICIOUS
      </Badge>
    );
  }
  return (
    <Badge variant="low" dot className={className}>
      {norm.includes('low') ? 'LOW RISK' : 'CLEAN'}
    </Badge>
  );
};

export const TypeBadge: React.FC<{ type: AnalysisType | string; className?: string }> = ({
  type,
  className,
}) => {
  const norm = type.toLowerCase();
  switch (norm) {
    case 'email':
      return (
        <Badge variant="cyber" className={className}>
          ✉️ Email
        </Badge>
      );
    case 'screenshot':
      return (
        <Badge variant="purple" className={className}>
          🖼️ Screenshot
        </Badge>
      );
    case 'website':
      return (
        <Badge variant="cyber" className={className}>
          🌐 Website
        </Badge>
      );
    case 'file':
      return (
        <Badge variant="medium" className={className}>
          📁 File
        </Badge>
      );
    default:
      return (
        <Badge variant="default" className={className}>
          {type}
        </Badge>
      );
  }
};
