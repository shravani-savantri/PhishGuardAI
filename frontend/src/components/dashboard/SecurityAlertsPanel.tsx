import React from 'react';
import { Card } from '../ui/Card';
import type { SecurityAlertItem } from '../../types';
import { ShieldAlert, AlertTriangle, Info, BellRing } from 'lucide-react';

interface SecurityAlertsPanelProps {
  alerts: SecurityAlertItem[];
}

export const SecurityAlertsPanel: React.FC<SecurityAlertsPanelProps> = ({ alerts }) => {
  const getSeverityBadge = (severity: string) => {
    switch (severity.toLowerCase()) {
      case 'critical':
      case 'high':
        return (
          <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-rose-950/80 text-rose-300 border border-rose-800/80 flex items-center gap-1">
            <ShieldAlert className="w-3 h-3" />
            CRITICAL
          </span>
        );
      case 'medium':
        return (
          <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-amber-950/80 text-amber-300 border border-amber-800/80 flex items-center gap-1">
            <AlertTriangle className="w-3 h-3" />
            ELEVATED
          </span>
        );
      default:
        return (
          <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-cyan-950/80 text-cyan-300 border border-cyan-800/80 flex items-center gap-1">
            <Info className="w-3 h-3" />
            INFO
          </span>
        );
    }
  };

  return (
    <Card
      title={
        <div className="flex items-center gap-2">
          <BellRing className="w-4 h-4 text-rose-400" />
          <span>Security Alerts Stream</span>
        </div>
      }
      subtitle="Real-time defensive triage and threat notifications"
      className="col-span-1"
    >
      <div className="space-y-3">
        {alerts.map((alert) => (
          <div
            key={alert.id}
            className="p-3.5 rounded-xl bg-slate-950/50 border border-slate-800/80 hover:border-cyan-500/30 transition-all flex flex-col gap-2 group"
          >
            <div className="flex items-start justify-between gap-2">
              <div className="flex items-center gap-2">
                {getSeverityBadge(alert.severity)}
                <span className="text-[10px] font-mono text-slate-400">{alert.category}</span>
              </div>
              <span className="text-[10px] text-slate-500 font-mono flex-shrink-0">
                {alert.timestamp}
              </span>
            </div>

            <h4 className="text-xs font-semibold text-slate-200 group-hover:text-cyan-300 transition-colors">
              {alert.title}
            </h4>

            <p className="text-[11px] text-slate-400 leading-relaxed">
              {alert.description}
            </p>
          </div>
        ))}
      </div>
    </Card>
  );
};
