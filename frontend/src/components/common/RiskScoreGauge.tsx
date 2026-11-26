import React from 'react';

interface RiskScoreGaugeProps {
  score: number; // 0-100
  riskLevel: 'Low' | 'Medium' | 'High';
  size?: number;
}

export const RiskScoreGauge: React.FC<RiskScoreGaugeProps> = ({
  score,
  riskLevel,
  size = 180,
}) => {
  const strokeWidth = 14;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const progress = Math.min(Math.max(score, 0), 100);
  const strokeDashoffset = circumference - (progress / 100) * circumference;

  const colors = {
    Low: {
      stroke: '#10b981',
      glow: 'rgba(16, 185, 129, 0.3)',
      text: 'text-emerald-400',
      label: 'Low Risk',
    },
    Medium: {
      stroke: '#f59e0b',
      glow: 'rgba(245, 158, 11, 0.3)',
      text: 'text-amber-400',
      label: 'Medium Risk',
    },
    High: {
      stroke: '#ef4444',
      glow: 'rgba(239, 68, 68, 0.35)',
      text: 'text-rose-400',
      label: 'High Risk',
    },
  };

  const theme = colors[riskLevel] || colors.Low;

  return (
    <div className="relative flex flex-col items-center justify-center select-none">
      <svg
        width={size}
        height={size}
        className="transform -rotate-90 transition-all duration-700 ease-out"
      >
        {/* Background Track Circle */}
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          stroke="#1e293b"
          strokeWidth={strokeWidth}
          fill="transparent"
          strokeDasharray="4 4"
        />

        {/* Outer Glow filter */}
        <defs>
          <filter id={`gauge-glow-${riskLevel}`} x="-20%" y="-20%" width="140%" height="140%">
            <feDropShadow dx="0" dy="0" stdDeviation="6" floodColor={theme.glow} />
          </filter>
        </defs>

        {/* Progress Arc */}
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          stroke={theme.stroke}
          strokeWidth={strokeWidth}
          strokeDasharray={circumference}
          strokeDashoffset={strokeDashoffset}
          strokeLinecap="round"
          fill="transparent"
          filter={`url(#gauge-glow-${riskLevel})`}
          className="transition-all duration-1000 ease-out"
        />
      </svg>

      {/* Centered Score & Classification */}
      <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
        <span className="text-4xl sm:text-5xl font-extrabold font-mono tracking-tight text-slate-100">
          {score}
        </span>
        <span className="text-[11px] font-mono uppercase tracking-widest text-slate-400 mt-0.5">
          Score / 100
        </span>
        <span
          className={`text-xs font-bold uppercase tracking-wider mt-1 px-2.5 py-0.5 rounded-full bg-slate-950/80 border border-slate-800 ${theme.text}`}
        >
          {theme.label}
        </span>
      </div>
    </div>
  );
};
