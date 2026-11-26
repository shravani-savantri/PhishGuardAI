import React from 'react';
import { Card } from '../ui/Card';
import type { RiskDistribution } from '../../types';
import { Shield, AlertTriangle, ShieldAlert } from 'lucide-react';

interface RiskDistributionBarProps {
  data: RiskDistribution;
}

export const RiskDistributionBar: React.FC<RiskDistributionBarProps> = ({ data }) => {
  return (
    <Card
      title={
        <div className="flex items-center gap-2">
          <Shield className="w-4 h-4 text-cyan-400" />
          <span>Risk Classification Breakdown</span>
        </div>
      }
      subtitle="Severity ratio across all indexed security scans"
      className="col-span-1 lg:col-span-3"
    >
      {/* Visual Multi-Segment Bar */}
      <div className="w-full h-4 bg-slate-900 rounded-full overflow-hidden flex border border-slate-800 p-0.5 gap-1">
        <div
          className="h-full rounded-l-full bg-gradient-to-r from-emerald-500 to-teal-400 transition-all duration-500"
          style={{ width: `${Math.max(data.low_pct, 4)}%` }}
          title={`Low Risk: ${data.low_pct}%`}
        />
        <div
          className="h-full bg-gradient-to-r from-amber-500 to-yellow-400 transition-all duration-500"
          style={{ width: `${Math.max(data.medium_pct, 4)}%` }}
          title={`Medium Risk: ${data.medium_pct}%`}
        />
        <div
          className="h-full rounded-r-full bg-gradient-to-r from-rose-600 to-red-500 transition-all duration-500"
          style={{ width: `${Math.max(data.high_pct, 4)}%` }}
          title={`High Risk: ${data.high_pct}%`}
        />
      </div>

      {/* Numerical Labels */}
      <div className="grid grid-cols-3 gap-4 mt-4 pt-3 border-t border-slate-800/80">
        <div className="flex items-center gap-3 p-3 rounded-xl bg-emerald-950/20 border border-emerald-500/20">
          <div className="w-8 h-8 rounded-lg bg-emerald-500/20 flex items-center justify-center text-emerald-400">
            <Shield className="w-4 h-4" />
          </div>
          <div>
            <span className="text-xs text-slate-400 block font-medium">Low Risk</span>
            <div className="flex items-baseline gap-2">
              <span className="text-lg font-bold text-emerald-400 font-mono">{data.low}</span>
              <span className="text-xs text-slate-500">({data.low_pct}%)</span>
            </div>
          </div>
        </div>

        <div className="flex items-center gap-3 p-3 rounded-xl bg-amber-950/20 border border-amber-500/20">
          <div className="w-8 h-8 rounded-lg bg-amber-500/20 flex items-center justify-center text-amber-400">
            <AlertTriangle className="w-4 h-4" />
          </div>
          <div>
            <span className="text-xs text-slate-400 block font-medium">Medium Risk</span>
            <div className="flex items-baseline gap-2">
              <span className="text-lg font-bold text-amber-400 font-mono">{data.medium}</span>
              <span className="text-xs text-slate-500">({data.medium_pct}%)</span>
            </div>
          </div>
        </div>

        <div className="flex items-center gap-3 p-3 rounded-xl bg-rose-950/20 border border-rose-500/20">
          <div className="w-8 h-8 rounded-lg bg-rose-500/20 flex items-center justify-center text-rose-400">
            <ShieldAlert className="w-4 h-4" />
          </div>
          <div>
            <span className="text-xs text-slate-400 block font-medium">High Risk</span>
            <div className="flex items-baseline gap-2">
              <span className="text-lg font-bold text-rose-400 font-mono">{data.high}</span>
              <span className="text-xs text-slate-500">({data.high_pct}%)</span>
            </div>
          </div>
        </div>
      </div>
    </Card>
  );
};
