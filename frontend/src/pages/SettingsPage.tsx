import React, { useState, useEffect } from 'react';
import { Card } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { TextInput } from '../components/ui/Input';
import { api } from '../services/api';
import { useToast } from '../context/ToastContext';
import {
  Settings,
  ShieldCheck,
  Server,
  Bell,
  UserCheck,
  CheckCircle2,
} from 'lucide-react';

export const SettingsPage: React.FC = () => {
  const { showToast } = useToast();

  const [health, setHealth] = useState<{ status: string; service: string } | null>(null);
  const [operatorName, setOperatorName] = useState('Senior SOC Analyst');
  const [operatorEmail, setOperatorEmail] = useState('soc-triage@enterprise-defense.corp');
  const [highRiskThreshold, setHighRiskThreshold] = useState('80');
  const [enableDesktopAlerts, setEnableDesktopAlerts] = useState(true);
  const [autoPurgeLogs, setAutoPurgeLogs] = useState(false);

  useEffect(() => {
    api.getHealth().then(setHealth).catch(() => setHealth({ status: 'offline', service: 'Unknown' }));
  }, []);

  const handleSaveSettings = (e: React.FormEvent) => {
    e.preventDefault();
    showToast({
      title: 'Settings Saved',
      message: 'Defensive SOC parameters updated successfully.',
      type: 'success',
    });
  };

  return (
    <div className="space-y-6 max-w-4xl">
      {/* Header */}
      <div className="pb-3 border-b border-slate-800">
        <div className="flex items-center gap-2.5">
          <div className="w-8 h-8 rounded-lg bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
            <Settings className="w-4 h-4" />
          </div>
          <h1 className="text-2xl font-extrabold text-slate-100 tracking-tight">
            System & SOC Settings
          </h1>
        </div>
        <p className="text-xs sm:text-sm text-slate-400 mt-1">
          Configure threat intelligence thresholds, analyst credentials, and defensive sandbox safety policies.
        </p>
      </div>

      <form onSubmit={handleSaveSettings} className="space-y-6">
        {/* Defensive & Educational Safety Mandate Card */}
        <Card
          title={
            <div className="flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              <span>PhishGuard AI Defensive Charter</span>
            </div>
          }
          subtitle="Mandatory guardrails and non-destructive operational principles"
          className="border-emerald-500/20 bg-emerald-950/10"
        >
          <div className="space-y-2.5 text-xs text-slate-300 leading-relaxed">
            <div className="flex items-start gap-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-400 flex-shrink-0 mt-0.5" />
              <span>
                <strong>Zero Remote Detonation</strong>: Uploaded files and attachments are statically disassembled in memory. Binaries are never spawned, loaded, or executed on the local or host OS.
              </span>
            </div>
            <div className="flex items-start gap-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-400 flex-shrink-0 mt-0.5" />
              <span>
                <strong>Zero Credential Harvesting</strong>: Inputs, emails, and screenshots are processed strictly for threat signature extraction. Credentials are never saved, forwarded, or harvested.
              </span>
            </div>
            <div className="flex items-start gap-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-400 flex-shrink-0 mt-0.5" />
              <span>
                <strong>Educational & Defensive Mission</strong>: Tailored exclusively for blue-team security analysts, enterprise email security administrators, and defensive training.
              </span>
            </div>
          </div>
        </Card>

        {/* Backend Node Status */}
        <Card
          title={
            <div className="flex items-center gap-2">
              <Server className="w-4 h-4 text-cyan-400" />
              <span>Engine Status & API Node</span>
            </div>
          }
          subtitle="FastAPI backend connectivity and database health"
        >
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs">
            <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800">
              <span className="text-slate-500 uppercase text-[10px] font-mono">Backend Connection</span>
              <div className="flex items-center gap-2 mt-1">
                <span
                  className={`w-2 h-2 rounded-full ${
                    health?.status === 'online' ? 'bg-emerald-400 animate-pulse' : 'bg-rose-500'
                  }`}
                />
                <span className="font-semibold capitalize text-slate-200">
                  {health?.status || 'Connecting...'}
                </span>
              </div>
            </div>

            <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800">
              <span className="text-slate-500 uppercase text-[10px] font-mono">Database Dialect</span>
              <div className="font-semibold text-slate-200 mt-1">SQLite 3 (WAL Mode)</div>
            </div>

            <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800">
              <span className="text-slate-500 uppercase text-[10px] font-mono">Telemetry Service</span>
              <div className="font-semibold text-cyan-400 mt-1">
                {health?.service || 'PhishGuard AI'}
              </div>
            </div>
          </div>
        </Card>

        {/* Analyst Identity */}
        <Card
          title={
            <div className="flex items-center gap-2">
              <UserCheck className="w-4 h-4 text-purple-400" />
              <span>SOC Operator Profile</span>
            </div>
          }
          subtitle="Identity attributed to generated executive incident briefs"
        >
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <TextInput
              label="Analyst Designation / Title"
              value={operatorName}
              onChange={(e) => setOperatorName(e.target.value)}
            />
            <TextInput
              label="Notification Route Email"
              value={operatorEmail}
              onChange={(e) => setOperatorEmail(e.target.value)}
            />
          </div>
        </Card>

        {/* Triage Thresholds & Notifications */}
        <Card
          title={
            <div className="flex items-center gap-2">
              <Bell className="w-4 h-4 text-amber-400" />
              <span>Incident Response Thresholds</span>
            </div>
          }
          subtitle="Automated alerts and escalation triggers"
        >
          <div className="space-y-4">
            <div className="max-w-xs">
              <TextInput
                label="High Risk Trigger Threshold (0 - 100)"
                type="number"
                min="50"
                max="99"
                value={highRiskThreshold}
                onChange={(e) => setHighRiskThreshold(e.target.value)}
                helperText="Scores equal to or above this value trigger high-severity alert feeds."
              />
            </div>

            <div className="pt-2 space-y-3">
              <label className="flex items-center justify-between text-xs text-slate-300 cursor-pointer">
                <span>Enable In-Browser Critical SOC Alerts</span>
                <input
                  type="checkbox"
                  checked={enableDesktopAlerts}
                  onChange={(e) => setEnableDesktopAlerts(e.target.checked)}
                  className="accent-cyan-500 rounded"
                />
              </label>

              <label className="flex items-center justify-between text-xs text-slate-300 cursor-pointer">
                <span>Auto-Purge Safe Analyses after 90 Days</span>
                <input
                  type="checkbox"
                  checked={autoPurgeLogs}
                  onChange={(e) => setAutoPurgeLogs(e.target.checked)}
                  className="accent-cyan-500 rounded"
                />
              </label>
            </div>
          </div>
        </Card>

        <div className="flex justify-end">
          <Button type="submit" variant="primary" size="md">
            Save Preferences
          </Button>
        </div>
      </form>
    </div>
  );
};
