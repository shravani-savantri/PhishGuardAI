import React from 'react';
import { Card } from '../ui/Card';
import { TrendingUp, TrendingDown, ShieldAlert, ShieldCheck, Activity, AlertTriangle } from 'lucide-react';
import type { MetricCardData } from '../../types';

interface MetricCardProps {
  data?: MetricCardData;
  type: 'total' | 'high_risk' | 'suspicious' | 'security_status';
}

export const MetricCard: React.FC<MetricCardProps> = ({ data, type }) => {
  if (!data) {
    return (
      <Card className="h-32 animate-pulse flex items-center justify-center">
        <div className="w-8 h-8 rounded-full bg-slate-800" />
      </Card>
    );
  }

  const icons = {
    total: <Activity className="w-5 h-5 text-cyan-400" />,
    high_risk: <ShieldAlert className="w-5 h-5 text-red-400" />,
    suspicious: <AlertTriangle className="w-5 h-5 text-amber-400" />,
    security_status: <ShieldCheck className="w-5 h-5 text-emerald-400" />,
  };

  const glows: Record<string, 'cyan' | 'purple' | 'red' | 'none'> = {
    total: 'cyan',
    high_risk: 'red',
    suspicious: 'purple',
    security_status: 'cyan',
  };

  const badgeBg = {
    total: 'bg-cyan-950/40 border-cyan-800/40',
    high_risk: 'bg-red-950/40 border-red-800/40',
    suspicious: 'bg-amber-950/40 border-amber-800/40',
    security_status: 'bg-emerald-950/40 border-emerald-800/40',
  };

  return (
    <Card glow={glows[type]} className="relative overflow-hidden group">
      {/* Background cyber grid line accent */}
      <div className="absolute -top-12 -right-12 w-28 h-28 bg-gradient-to-br from-cyan-500/10 via-purple-500/5 to-transparent rounded-full blur-2xl group-hover:scale-125 transition-transform duration-500 pointer-events-none" />

      <div className="flex items-center justify-between">
        <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
          {data.title}
        </span>
        <div className={`p-2 rounded-xl border ${badgeBg[type]}`}>{icons[type]}</div>
      </div>

      <div className="mt-3 flex items-baseline gap-2">
        <span className="text-3xl font-extrabold tracking-tight text-slate-100 font-mono">
          {data.value}
        </span>
      </div>

      <div className="mt-3 pt-3 border-t border-slate-800/80 flex items-center justify-between text-xs">
        <div className="flex items-center gap-1.5 text-slate-400">
          {data.is_positive_trend ? (
            <TrendingUp className="w-3.5 h-3.5 text-emerald-400" />
          ) : (
            <TrendingDown className="w-3.5 h-3.5 text-rose-400" />
          )}
          <span className={data.is_positive_trend ? 'text-emerald-400 font-medium' : 'text-rose-400 font-medium'}>
            {data.change_pct}
          </span>
        </div>
        <span className="text-[11px] text-slate-500 truncate max-w-[120px]">
          {data.status_label}
        </span>
      </div>
    </Card>
  );
};
