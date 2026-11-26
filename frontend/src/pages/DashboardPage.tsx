import React, { useEffect, useState } from 'react';
import { api } from '../services/api';
import type { DashboardStats } from '../types';
import { MetricCard } from '../components/dashboard/MetricCard';
import { ThreatActivityChart } from '../components/dashboard/ThreatActivityChart';
import { ThreatDistributionChart } from '../components/dashboard/ThreatDistributionChart';
import { RiskDistributionBar } from '../components/dashboard/RiskDistributionBar';
import { RecentAnalysesTable } from '../components/dashboard/RecentAnalysesTable';
import { SecurityAlertsPanel } from '../components/dashboard/SecurityAlertsPanel';
import { Button } from '../components/ui/Button';
import { useNavigation } from '../context/NavigationContext';
import { Shield, PlusCircle, RefreshCw } from 'lucide-react';

export const DashboardPage: React.FC = () => {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const { setCurrentPage } = useNavigation();

  const loadData = async () => {
    try {
      const data = await api.getDashboardStats();
      setStats(data);
    } catch (err) {
      console.error('Failed to load dashboard stats:', err);
    } finally {
      setIsRefreshing(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleRefresh = () => {
    setIsRefreshing(true);
    loadData();
  };

  return (
    <div className="space-y-6">
      {/* Dashboard Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-slate-800/80">
        <div>
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
              <Shield className="w-4 h-4" />
            </div>
            <h1 className="text-2xl font-extrabold text-slate-100 tracking-tight">
              Security Overview
            </h1>
          </div>
          <p className="text-xs sm:text-sm text-slate-400 mt-1">
            Monitor and analyze potential cyber threats in one place.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <Button
            variant="secondary"
            size="sm"
            leftIcon={<RefreshCw className={`w-3.5 h-3.5 ${isRefreshing ? 'animate-spin' : ''}`} />}
            onClick={handleRefresh}
            disabled={isRefreshing}
          >
            Refresh Telemetry
          </Button>
          <Button
            variant="primary"
            size="sm"
            leftIcon={<PlusCircle className="w-4 h-4" />}
            onClick={() => setCurrentPage('email')}
          >
            New Analysis
          </Button>
        </div>
      </div>

      {/* 4 Metric Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard data={stats?.metrics?.total_analyses} type="total" />
        <MetricCard data={stats?.metrics?.high_risk_threats} type="high_risk" />
        <MetricCard data={stats?.metrics?.suspicious_items} type="suspicious" />
        <MetricCard data={stats?.metrics?.security_status} type="security_status" />
      </div>

      {/* Threat Activity Trends + Vector Donut Distribution */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <ThreatActivityChart data={stats?.threat_activity || []} />
        <ThreatDistributionChart data={stats?.threat_distribution || []} />
      </div>

      {/* Risk Distribution Breakdown */}
      {stats?.risk_distribution && (
        <RiskDistributionBar data={stats.risk_distribution} />
      )}

      {/* Recent Threat Analyses Table + Real-time Security Alerts */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <RecentAnalysesTable analyses={stats?.recent_analyses || []} />
        <SecurityAlertsPanel alerts={stats?.security_alerts || []} />
      </div>
    </div>
  );
};
