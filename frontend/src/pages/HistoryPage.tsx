import React, { useState, useEffect } from 'react';
import { Card } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { RiskBadge, VerdictBadge, TypeBadge } from '../components/ui/Badge';
import { api } from '../services/api';
import { useToast } from '../context/ToastContext';
import { useNavigation } from '../context/NavigationContext';
import type { AnalysisRecord, AnalysisType, RiskLevel } from '../types';
import {
  History,
  Search,
  Trash2,
  Eye,
  Calendar,
  RefreshCw,
} from 'lucide-react';

export const HistoryPage: React.FC = () => {
  const { showToast } = useToast();
  const { setSelectedAnalysis, globalSearchQuery } = useNavigation();

  const [analyses, setAnalyses] = useState<AnalysisRecord[]>([]);
  const [isLoading, setIsLoading] = useState(true);

  // Filters
  const [searchTerm, setSearchTerm] = useState(globalSearchQuery || '');
  const [selectedType, setSelectedType] = useState<AnalysisType | 'all'>('all');
  const [selectedRisk, setSelectedRisk] = useState<RiskLevel | 'all'>('all');
  const [sortBy, setSortBy] = useState<string>('created_at_desc');

  const fetchAnalyses = async () => {
    setIsLoading(true);
    try {
      const data = await api.getAnalyses({
        type: selectedType,
        risk_level: selectedRisk,
        search: searchTerm,
        sort_by: sortBy,
      });
      setAnalyses(data);
    } catch (err) {
      console.error('Failed to load history:', err);
      showToast({ title: 'Error', message: 'Failed to retrieve analysis records.', type: 'error' });
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchAnalyses();
  }, [selectedType, selectedRisk, sortBy]);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    fetchAnalyses();
  };

  const handleDelete = async (id: number, name: string) => {
    if (!confirm(`Are you sure you want to delete analysis record for "${name}"?`)) {
      return;
    }
    try {
      await api.deleteAnalysis(id);
      setAnalyses((prev) => prev.filter((a) => a.id !== id));
      showToast({
        title: 'Record Deleted',
        message: `Analysis #${id} removed from the database.`,
        type: 'info',
      });
    } catch (err) {
      console.error('Delete error:', err);
      showToast({ title: 'Delete Failed', message: 'Could not remove analysis.', type: 'error' });
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-3 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
              <History className="w-4 h-4" />
            </div>
            <h1 className="text-2xl font-extrabold text-slate-100 tracking-tight">
              Analysis History & Audit Log
            </h1>
          </div>
          <p className="text-xs sm:text-sm text-slate-400 mt-1">
            Browse, filter, and audit past defensive security scans across email, web, screenshot, and file vectors.
          </p>
        </div>

        <Button
          variant="secondary"
          size="sm"
          leftIcon={<RefreshCw className={`w-3.5 h-3.5 ${isLoading ? 'animate-spin' : ''}`} />}
          onClick={fetchAnalyses}
        >
          Refresh Logs
        </Button>
      </div>

      {/* Filter & Search Bar */}
      <Card className="p-4 space-y-3">
        <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
          {/* Search Input */}
          <form onSubmit={handleSearchSubmit} className="md:col-span-5 relative">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              placeholder="Search by target, domain, category..."
              className="w-full bg-slate-950/80 border border-slate-800 focus:border-cyan-500 rounded-lg pl-9 pr-3 py-2 text-xs text-slate-100 placeholder-slate-500 focus:outline-none focus:ring-1 focus:ring-cyan-500"
            />
          </form>

          {/* Type Filter */}
          <div className="md:col-span-2">
            <select
              value={selectedType}
              onChange={(e) => setSelectedType(e.target.value as any)}
              className="w-full bg-slate-950/80 border border-slate-800 focus:border-cyan-500 rounded-lg px-3 py-2 text-xs text-slate-200 focus:outline-none"
            >
              <option value="all">All Vectors</option>
              <option value="email">Emails</option>
              <option value="screenshot">Screenshots</option>
              <option value="website">Websites</option>
              <option value="file">Files</option>
            </select>
          </div>

          {/* Risk Filter */}
          <div className="md:col-span-2">
            <select
              value={selectedRisk}
              onChange={(e) => setSelectedRisk(e.target.value as any)}
              className="w-full bg-slate-950/80 border border-slate-800 focus:border-cyan-500 rounded-lg px-3 py-2 text-xs text-slate-200 focus:outline-none"
            >
              <option value="all">All Risk Levels</option>
              <option value="High">High Risk</option>
              <option value="Medium">Medium Risk</option>
              <option value="Low">Low Risk</option>
            </select>
          </div>

          {/* Sort By */}
          <div className="md:col-span-3">
            <select
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value)}
              className="w-full bg-slate-950/80 border border-slate-800 focus:border-cyan-500 rounded-lg px-3 py-2 text-xs text-slate-200 focus:outline-none"
            >
              <option value="created_at_desc">Sort: Newest First</option>
              <option value="created_at_asc">Sort: Oldest First</option>
              <option value="risk_desc">Sort: Highest Risk First</option>
              <option value="risk_asc">Sort: Lowest Risk First</option>
            </select>
          </div>
        </div>
      </Card>

      {/* History Table */}
      <Card className="overflow-hidden p-0">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800 bg-slate-950/60 text-[11px] uppercase tracking-wider text-slate-400">
                <th className="py-3 px-4 font-semibold">ID</th>
                <th className="py-3 px-4 font-semibold">Type</th>
                <th className="py-3 px-4 font-semibold">Item Identifier / Target</th>
                <th className="py-3 px-4 font-semibold">Category</th>
                <th className="py-3 px-4 font-semibold">Risk Score</th>
                <th className="py-3 px-4 font-semibold">Verdict</th>
                <th className="py-3 px-4 font-semibold">Date & Time</th>
                <th className="py-3 px-4 font-semibold text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 text-xs">
              {analyses.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-12 text-center text-slate-500">
                    {isLoading ? 'Loading analysis history from database...' : 'No matching analysis records found.'}
                  </td>
                </tr>
              ) : (
                analyses.map((item) => (
                  <tr
                    key={item.id}
                    className="hover:bg-slate-900/50 transition-colors group cursor-pointer"
                    onClick={() => setSelectedAnalysis(item)}
                  >
                    <td className="py-3 px-4 font-mono text-slate-500">#{item.id}</td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <TypeBadge type={item.analysis_type} />
                    </td>
                    <td className="py-3 px-4 font-medium text-slate-200 max-w-xs truncate">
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
                      <div className="flex items-center gap-1.5">
                        <Calendar className="w-3.5 h-3.5 text-slate-500" />
                        <span>{new Date(item.created_at).toLocaleString()}</span>
                      </div>
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                      <div className="flex items-center justify-end gap-1.5">
                        <Button
                          variant="ghost"
                          size="sm"
                          leftIcon={<Eye className="w-3.5 h-3.5" />}
                          onClick={() => setSelectedAnalysis(item)}
                        >
                          View Details
                        </Button>
                        <button
                          onClick={() => handleDelete(item.id, item.name)}
                          className="p-1.5 text-slate-500 hover:text-rose-400 hover:bg-rose-950/30 rounded-lg transition-colors"
                          title="Delete record"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
};
