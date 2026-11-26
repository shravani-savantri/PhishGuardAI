import React from 'react';
import type { AnalysisRecord } from '../../types';
import { Modal } from '../ui/Modal';
import { RiskBadge, VerdictBadge, TypeBadge } from '../ui/Badge';
import { Button } from '../ui/Button';
import { useNavigation } from '../../context/NavigationContext';
import { ShieldAlert, ShieldCheck, MessageSquare, Trash2, Calendar, FileText } from 'lucide-react';

interface AnalysisDetailsModalProps {
  analysis: AnalysisRecord | null;
  isOpen: boolean;
  onClose: () => void;
  onDelete?: (id: number) => void;
}

export const AnalysisDetailsModal: React.FC<AnalysisDetailsModalProps> = ({
  analysis,
  isOpen,
  onClose,
  onDelete,
}) => {
  const { navigateToAssistantWithAnalysis } = useNavigation();

  if (!analysis) return null;

  return (
    <Modal
      isOpen={isOpen}
      onClose={onClose}
      title={
        <div className="flex items-center gap-2">
          <span>Analysis Dossier #{analysis.id}</span>
          <TypeBadge type={analysis.analysis_type} />
        </div>
      }
      subtitle={analysis.name}
      maxWidth="3xl"
      footer={
        <>
          {onDelete && (
            <Button
              variant="danger"
              size="sm"
              leftIcon={<Trash2 className="w-4 h-4" />}
              onClick={() => {
                onDelete(analysis.id);
                onClose();
              }}
            >
              Delete Record
            </Button>
          )}
          <Button
            variant="cyber"
            size="sm"
            leftIcon={<MessageSquare className="w-4 h-4" />}
            onClick={() => {
              onClose();
              navigateToAssistantWithAnalysis(analysis);
            }}
          >
            Ask AI Assistant About This
          </Button>
          <Button variant="secondary" size="sm" onClick={onClose}>
            Close
          </Button>
        </>
      }
    >
      {/* Top Threat Metrics Bar */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-3 p-4 rounded-xl bg-slate-950/60 border border-slate-800">
        <div>
          <span className="text-[11px] text-slate-400 block uppercase">Threat Verdict</span>
          <div className="mt-1">
            <VerdictBadge verdict={analysis.verdict} />
          </div>
        </div>
        <div>
          <span className="text-[11px] text-slate-400 block uppercase">Risk Classification</span>
          <div className="mt-1">
            <RiskBadge risk={analysis.risk_level} />
          </div>
        </div>
        <div>
          <span className="text-[11px] text-slate-400 block uppercase">Risk Score</span>
          <div className="text-xl font-bold text-slate-100 mt-0.5 font-mono">
            {analysis.risk_score} <span className="text-xs text-slate-500 font-normal">/ 100</span>
          </div>
        </div>
        <div>
          <span className="text-[11px] text-slate-400 block uppercase">Analyzed On</span>
          <div className="text-xs text-slate-300 mt-1 flex items-center gap-1">
            <Calendar className="w-3.5 h-3.5 text-slate-400" />
            {new Date(analysis.created_at).toLocaleString()}
          </div>
        </div>
      </div>

      {/* Input Summary */}
      <div>
        <h4 className="text-xs font-semibold text-slate-300 uppercase tracking-wider mb-2 flex items-center gap-1.5">
          <FileText className="w-4 h-4 text-cyan-400" /> Technical Input Summary
        </h4>
        <div className="p-3.5 rounded-xl bg-slate-950/80 border border-slate-800/80 text-xs text-slate-200 leading-relaxed font-mono">
          {analysis.input_summary || 'No summary parameters supplied.'}
        </div>
      </div>

      {/* Detected Indicators */}
      <div>
        <h4 className="text-xs font-semibold text-slate-300 uppercase tracking-wider mb-2 flex items-center gap-1.5">
          <ShieldAlert className="w-4 h-4 text-red-400" /> Detected Threat Indicators (
          {analysis.indicators?.length || 0})
        </h4>
        <div className="space-y-1.5">
          {analysis.indicators && analysis.indicators.length > 0 ? (
            analysis.indicators.map((ind, i) => (
              <div
                key={i}
                className="flex items-start gap-2.5 p-2.5 rounded-lg bg-red-950/20 border border-red-900/30 text-xs text-red-200"
              >
                <span className="w-1.5 h-1.5 rounded-full bg-red-400 mt-1.5 flex-shrink-0" />
                <span className="flex-1 leading-snug">{ind}</span>
              </div>
            ))
          ) : (
            <div className="p-3 rounded-lg bg-emerald-950/20 border border-emerald-900/30 text-xs text-emerald-300 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              <span>No malicious threat signatures were flagged during analysis.</span>
            </div>
          )}
        </div>
      </div>

      {/* Defensive Recommendations */}
      <div>
        <h4 className="text-xs font-semibold text-slate-300 uppercase tracking-wider mb-2 flex items-center gap-1.5">
          <ShieldCheck className="w-4 h-4 text-cyan-400" /> Recommended Defensive Mitigation
        </h4>
        <div className="space-y-1.5">
          {analysis.recommendations && analysis.recommendations.length > 0 ? (
            analysis.recommendations.map((rec, i) => (
              <div
                key={i}
                className="flex items-start gap-2.5 p-2.5 rounded-lg bg-cyan-950/20 border border-cyan-900/30 text-xs text-cyan-200"
              >
                <span className="w-1.5 h-1.5 rounded-full bg-cyan-400 mt-1.5 flex-shrink-0" />
                <span className="flex-1 leading-snug">{rec}</span>
              </div>
            ))
          ) : (
            <p className="text-xs text-slate-500 italic">Standard corporate hygiene applies.</p>
          )}
        </div>
      </div>
    </Modal>
  );
};
