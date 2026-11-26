import React from 'react';
import { Card } from '../ui/Card';
import { RiskBadge, VerdictBadge, TypeBadge } from '../ui/Badge';
import { Button } from '../ui/Button';
import type { AnalysisRecord } from '../../types';
import { useNavigation } from '../../context/NavigationContext';
import { ListFilter, Eye, ArrowRight, Clock } from 'lucide-react';

interface RecentAnalysesTableProps {
  analyses: AnalysisRecord[];
}

export const RecentAnalysesTable: React.FC<RecentAnalysesTableProps> = ({ analyses }) => {
  const { setSelectedAnalysis, setCurrentPage } = useNavigation();

  return (
    <Card
      title={
        <div className="flex items-center gap-2">
          <ListFilter className="w-4 h-4 text-cyan-400" />
          <span>Recent Threat Analyses</span>
        </div>
      }
      subtitle="Latest telemetry scanned across defensive ingestion pipelines"
      headerAction={
        <Button
          variant="ghost"
          size="sm"
          rightIcon={<ArrowRight className="w-4 h-4" />}
          onClick={() => setCurrentPage('history')}
        >
          View All History
        </Button>
      }
      className="col-span-1 lg:col-span-2 overflow-hidden"
    >
      <div className="overflow-x-auto -mx-5 -mb-5">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="border-b border-slate-800 bg-slate-950/40 text-[11px] uppercase tracking-wider text-slate-400">
              <th className="py-3 px-4 font-semibold">Type</th>
              <th className="py-3 px-4 font-semibold">Target / Subject</th>
              <th className="py-3 px-4 font-semibold">Category</th>
              <th className="py-3 px-4 font-semibold">Risk Score</th>
              <th className="py-3 px-4 font-semibold">Verdict</th>
              <th className="py-3 px-4 font-semibold">Time</th>
              <th className="py-3 px-4 font-semibold text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/60 text-xs">
            {analyses.length === 0 ? (
              <tr>
                <td colSpan={7} className="py-8 text-center text-slate-500">
                  No analysis records found. Run a new scan from the sidebar.
                </td>
              </tr>
            ) : (
              analyses.map((item) => (
                <tr
                  key={item.id}
                  className="hover:bg-slate-900/50 transition-colors group cursor-pointer"
                  onClick={() => setSelectedAnalysis(item)}
                >
                  <td className="py-3 px-4 whitespace-nowrap">
                    <TypeBadge type={item.analysis_type} />
                  </td>
                  <td className="py-3 px-4 font-medium text-slate-200 max-w-[200px] truncate">
                    {item.name}
                  </td>
                  <td className="py-3 px-4 text-slate-400 whitespace-nowrap">
                    {item.threat_category}
                  </td>
                  <td className="py-3 px-4 whitespace-nowrap">
                    <div className="flex items-center gap-2">
                      <span className="font-mono font-bold text-slate-200">{item.risk_score}</span>
                      <RiskBadge risk={item.risk_level} />
                    </div>
                  </td>
                  <td className="py-3 px-4 whitespace-nowrap">
                    <VerdictBadge verdict={item.verdict} />
                  </td>
                  <td className="py-3 px-4 text-slate-400 whitespace-nowrap">
                    <div className="flex items-center gap-1">
                      <Clock className="w-3 h-3 text-slate-500" />
                      <span>{new Date(item.created_at).toLocaleDateString()}</span>
                    </div>
                  </td>
                  <td className="py-3 px-4 text-right whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                    <Button
                      variant="ghost"
                      size="sm"
                      leftIcon={<Eye className="w-3.5 h-3.5" />}
                      onClick={() => setSelectedAnalysis(item)}
                    >
                      Inspect
                    </Button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </Card>
  );
};
