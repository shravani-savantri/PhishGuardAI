import React, { useState, useEffect } from 'react';
import { Card } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { Modal } from '../components/ui/Modal';
import { RiskBadge, VerdictBadge, TypeBadge } from '../components/ui/Badge';
import { api } from '../services/api';
import { useToast } from '../context/ToastContext';
import type { ReportItem } from '../types';
import {
  FileText,
  Download,
  Eye,
  Calendar,
  ShieldAlert,
  Printer,
  FileCheck2,
} from 'lucide-react';

export const ReportsPage: React.FC = () => {
  const { showToast } = useToast();
  const [reports, setReports] = useState<ReportItem[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [activeReport, setActiveReport] = useState<ReportItem | null>(null);

  const loadReports = async () => {
    setIsLoading(true);
    try {
      const data = await api.getReports();
      setReports(data);
    } catch (err) {
      console.error('Failed to load reports:', err);
      showToast({ title: 'Error', message: 'Failed to retrieve reports.', type: 'error' });
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    loadReports();
  }, []);

  const handleExport = (report: ReportItem) => {
    // Generate JSON download / simulate PDF generation export
    const exportData = JSON.stringify(report, null, 2);
    const blob = new Blob([exportData], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `PhishGuard_Report_${report.id}_${Date.now()}.json`;
    link.click();
    URL.revokeObjectURL(url);

    showToast({
      title: 'Report Exported',
      message: `Exported "${report.title}" as compliance JSON artifact.`,
      type: 'success',
    });
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-3 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-indigo-500/10 border border-indigo-500/30 flex items-center justify-center text-indigo-400">
              <FileText className="w-4 h-4" />
            </div>
            <h1 className="text-2xl font-extrabold text-slate-100 tracking-tight">
              Executive Security Reports
            </h1>
          </div>
          <p className="text-xs sm:text-sm text-slate-400 mt-1">
            Standardized threat dossiers and defensive briefing documents for audit and SOC compliance.
          </p>
        </div>
      </div>

      {/* Reports Grid */}
      {isLoading ? (
        <div className="py-16 text-center text-slate-500">Loading security reports...</div>
      ) : reports.length === 0 ? (
        <Card className="py-12 text-center text-slate-500 border-dashed border-slate-800">
          <FileText className="w-10 h-10 text-slate-600 mx-auto mb-3" />
          <h3 className="text-sm font-semibold text-slate-300">No Generated Reports Yet</h3>
          <p className="text-xs text-slate-500 mt-1">
            Run an analysis from the sidebar to automatically generate defensive audit briefs.
          </p>
        </Card>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
          {reports.map((report) => (
            <Card
              key={report.id}
              variant="interactive"
              className="flex flex-col justify-between group"
              onClick={() => setActiveReport(report)}
            >
              <div className="space-y-3">
                {/* Header line */}
                <div className="flex items-start justify-between gap-3">
                  <span className="text-[10px] font-mono text-cyan-400 font-semibold px-2 py-0.5 rounded bg-cyan-950/60 border border-cyan-800/60">
                    REPORT #{report.id}
                  </span>
                  {report.analysis && (
                    <RiskBadge risk={report.analysis.risk_level} />
                  )}
                </div>

                {/* Title */}
                <h3 className="text-base font-bold text-slate-100 group-hover:text-cyan-300 transition-colors leading-snug">
                  {report.title}
                </h3>

                {/* Summary preview */}
                <p className="text-xs text-slate-400 leading-relaxed line-clamp-3">
                  {report.summary}
                </p>

                {/* Associated Analysis Meta */}
                {report.analysis && (
                  <div className="p-3 rounded-lg bg-slate-950/60 border border-slate-800/80 text-xs flex items-center justify-between">
                    <div className="flex items-center gap-2 truncate">
                      <TypeBadge type={report.analysis.analysis_type} />
                      <span className="text-slate-300 truncate font-mono text-[11px]">
                        {report.analysis.name}
                      </span>
                    </div>
                    <span className="font-mono font-bold text-slate-200 flex-shrink-0 ml-2">
                      Score: {report.analysis.risk_score}
                    </span>
                  </div>
                )}
              </div>

              {/* Card Footer */}
              <div className="mt-4 pt-3 border-t border-slate-800/80 flex items-center justify-between text-xs" onClick={(e) => e.stopPropagation()}>
                <div className="flex items-center gap-1.5 text-slate-500">
                  <Calendar className="w-3.5 h-3.5" />
                  <span>{new Date(report.created_at).toLocaleDateString()}</span>
                </div>

                <div className="flex items-center gap-2">
                  <Button
                    variant="ghost"
                    size="sm"
                    leftIcon={<Eye className="w-3.5 h-3.5" />}
                    onClick={() => setActiveReport(report)}
                  >
                    View Report
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    leftIcon={<Download className="w-3.5 h-3.5" />}
                    onClick={() => handleExport(report)}
                  >
                    Export
                  </Button>
                </div>
              </div>
            </Card>
          ))}
        </div>
      )}

      {/* Full Executive Report Modal */}
      {activeReport && (
        <Modal
          isOpen={Boolean(activeReport)}
          onClose={() => setActiveReport(null)}
          title={
            <div className="flex items-center gap-2">
              <FileCheck2 className="w-5 h-5 text-cyan-400" />
              <span>{activeReport.title}</span>
            </div>
          }
          subtitle={`Generated on ${new Date(activeReport.created_at).toLocaleString()}`}
          maxWidth="3xl"
          footer={
            <>
              <Button
                variant="outline"
                size="sm"
                leftIcon={<Printer className="w-3.5 h-3.5" />}
                onClick={() => window.print()}
              >
                Print Brief
              </Button>
              <Button
                variant="cyber"
                size="sm"
                leftIcon={<Download className="w-3.5 h-3.5" />}
                onClick={() => handleExport(activeReport)}
              >
                Download Export
              </Button>
              <Button variant="secondary" size="sm" onClick={() => setActiveReport(null)}>
                Close
              </Button>
            </>
          }
        >
          {/* Executive Summary */}
          <div className="p-4 rounded-xl bg-slate-950/80 border border-slate-800 space-y-2">
            <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 block">
              Executive Threat Summary
            </span>
            <p className="text-xs sm:text-sm text-slate-200 leading-relaxed">
              {activeReport.summary}
            </p>
          </div>

          {/* Analysis Details if present */}
          {activeReport.analysis && (
            <div className="space-y-3">
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 p-3.5 rounded-xl bg-slate-950/60 border border-slate-800 text-xs">
                <div>
                  <span className="text-slate-400 block text-[10px] uppercase">Vector</span>
                  <div className="mt-1">
                    <TypeBadge type={activeReport.analysis.analysis_type} />
                  </div>
                </div>
                <div>
                  <span className="text-slate-400 block text-[10px] uppercase">Verdict</span>
                  <div className="mt-1">
                    <VerdictBadge verdict={activeReport.analysis.verdict} />
                  </div>
                </div>
                <div>
                  <span className="text-slate-400 block text-[10px] uppercase">Risk Level</span>
                  <div className="mt-1">
                    <RiskBadge risk={activeReport.analysis.risk_level} />
                  </div>
                </div>
                <div>
                  <span className="text-slate-400 block text-[10px] uppercase">Risk Score</span>
                  <span className="font-mono text-base font-bold text-slate-100">
                    {activeReport.analysis.risk_score} / 100
                  </span>
                </div>
              </div>

              {/* Observed Threat Indicators */}
              <div>
                <h4 className="text-xs font-semibold text-slate-300 uppercase tracking-wider mb-2 flex items-center gap-1.5">
                  <ShieldAlert className="w-4 h-4 text-rose-400" /> Evidence & Indicators
                </h4>
                <div className="space-y-1.5">
                  {activeReport.analysis.indicators?.map((ind, i) => (
                    <div key={i} className="p-2.5 rounded-lg bg-red-950/20 border border-red-900/30 text-xs text-red-200">
                      {ind}
                    </div>
                  ))}
                </div>
              </div>

              {/* Defensive Mitigation Plan */}
              <div>
                <h4 className="text-xs font-semibold text-slate-300 uppercase tracking-wider mb-2 flex items-center gap-1.5">
                  <FileCheck2 className="w-4 h-4 text-cyan-400" /> Recommended Action Items
                </h4>
                <div className="space-y-1.5">
                  {activeReport.analysis.recommendations?.map((rec, i) => (
                    <div key={i} className="p-2.5 rounded-lg bg-cyan-950/20 border border-cyan-900/30 text-xs text-cyan-200">
                      {rec}
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </Modal>
      )}
    </div>
  );
};
