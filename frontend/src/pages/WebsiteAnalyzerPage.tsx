import React, { useState } from 'react';
import { Card } from '../components/ui/Card';
import { TextInput } from '../components/ui/Input';
import { Button } from '../components/ui/Button';
import { RiskBadge, VerdictBadge } from '../components/ui/Badge';
import { RiskScoreGauge } from '../components/common/RiskScoreGauge';
import { useToast } from '../context/ToastContext';
import { useNavigation } from '../context/NavigationContext';
import { api } from '../services/api';
import type { UrlAnalysisResult } from '../types';
import {
  Globe,
  Shield,
  Search,
  CheckCircle2,
  AlertTriangle,
  MessageSquare,
  Sparkles,
  Lock,
  Unlock,
  AlertOctagon,
  Copy,
  Layers,
  RotateCcw,
  ExternalLink,
  ShieldAlert,
  Info,
  Hash,
  Link as LinkIcon,
  HelpCircle,
} from 'lucide-react';

interface PresetUrl {
  label: string;
  badge: string;
  badgeColor: string;
  url: string;
  category: string;
}

const PRESET_URLS: PresetUrl[] = [
  {
    label: 'Brand Lookalike & Typosquatting',
    badge: 'CRITICAL',
    badgeColor: 'text-rose-400 bg-rose-950/60 border-rose-800/60',
    url: 'http://paypa1-security-check.account-verification.xyz/login',
    category: 'Brand Deception',
  },
  {
    label: 'Raw IP Credential Portal',
    badge: 'HIGH RISK',
    badgeColor: 'text-rose-400 bg-rose-950/60 border-rose-800/60',
    url: 'http://194.28.11.22:8080/secure-banking/verify-account',
    category: 'Insecure IP Infrastructure',
  },
  {
    label: 'Authority @ Deception Exploit',
    badge: 'CRITICAL',
    badgeColor: 'text-rose-400 bg-rose-950/60 border-rose-800/60',
    url: 'https://www.google.com@phishing-target-portal.com/auth-verify',
    category: 'RFC 3986 Obfuscation',
  },
  {
    label: 'Obfuscated Shortened Link',
    badge: 'MODERATE',
    badgeColor: 'text-amber-400 bg-amber-950/60 border-amber-800/60',
    url: 'https://bit.ly/3xEmergencyPayrollUpdate',
    category: 'Obfuscated Destination',
  },
  {
    label: 'Legitimate Corporate Portal',
    badge: 'LOW RISK',
    badgeColor: 'text-emerald-400 bg-emerald-950/60 border-emerald-800/60',
    url: 'https://www.google.com/search?q=phishguard+ai',
    category: 'Verified Safe Infrastructure',
  },
];

export const WebsiteAnalyzerPage: React.FC = () => {
  const { showToast } = useToast();
  const { navigateToAssistantWithAnalysis } = useNavigation();

  const [url, setUrl] = useState('');
  const [isScanning, setIsScanning] = useState(false);
  const [result, setResult] = useState<UrlAnalysisResult | null>(null);

  const handleRunScan = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    const targetUrl = url.trim();
    if (!targetUrl) {
      showToast({ title: 'Missing URL', message: 'Please enter a target URL or select a preset to analyze.', type: 'warning' });
      return;
    }

    setIsScanning(true);
    setResult(null);

    try {
      const response = await api.analyzeWebsite({ url: targetUrl });
      setResult(response);

      if (response.risk_level === 'Critical' || response.risk_level === 'High') {
        showToast({
          title: 'Threat Signals Detected',
          message: `${response.verdict} identified (${response.risk_score}/100) on ${response.domain_details.domain}.`,
          type: 'error',
        });
      } else if (response.risk_level === 'Moderate') {
        showToast({
          title: 'Suspicious Indicators',
          message: `Elevated risk signals detected (${response.risk_score}/100).`,
          type: 'warning',
        });
      } else {
        showToast({
          title: 'Static Triage Complete',
          message: 'URL exhibits standard legitimate structural syntax.',
          type: 'success',
        });
      }
    } catch (err: any) {
      console.error('Scan error:', err);
      showToast({
        title: 'Analysis Error',
        message: err.message || 'Failed to inspect URL.',
        type: 'error',
      });
    } finally {
      setIsScanning(false);
    }
  };

  const handleSelectPreset = (preset: PresetUrl) => {
    setUrl(preset.url);
    setResult(null);
  };

  const handleReset = () => {
    setUrl('');
    setResult(null);
    showToast({ title: 'Workspace Reset', message: 'Target URL and inspection results cleared.', type: 'info' });
  };

  const handleCopy = (text: string, label: string) => {
    navigator.clipboard.writeText(text);
    showToast({ title: 'Copied to Clipboard', message: `${label} copied.`, type: 'info' });
  };

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-3 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
              <Globe className="w-4 h-4" />
            </div>
            <h1 className="text-2xl font-extrabold text-slate-100 tracking-tight">
              Website & URL Threat Analyzer
            </h1>
          </div>
          <p className="text-xs sm:text-sm text-slate-400 mt-1">
            Defensive static analysis of target URLs, domains, transport schemes, and deception heuristics without visiting websites.
          </p>
        </div>

        {result && (
          <Button
            variant="secondary"
            size="sm"
            leftIcon={<RotateCcw className="w-3.5 h-3.5" />}
            onClick={handleReset}
          >
            New URL Scan
          </Button>
        )}
      </div>

      {/* Main Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Input & Configuration Column */}
        <div className="lg:col-span-6 space-y-4">
          <Card
            title={
              <div className="flex items-center gap-2">
                <Search className="w-4 h-4 text-cyan-400" />
                <span>Target URL Ingestion</span>
              </div>
            }
            subtitle="Static offline structural analysis — strictly zero external requests"
          >
            <form onSubmit={handleRunScan} className="space-y-4">
              <div>
                <TextInput
                  label="Target URL String to Inspect"
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                  placeholder="e.g. https://login.microsoft.verify-account.xyz/auth or paypa1.com"
                  leftIcon={<Globe className="w-4 h-4 text-cyan-400" />}
                  required
                />
                <p className="text-[11px] text-slate-500 mt-1">
                  Accepts complete URLs, bare domains, defanged links (<code className="font-mono text-cyan-400">hxxp://</code>, <code className="font-mono text-cyan-400">[.]</code>), and shortlinks.
                </p>
              </div>

              {/* Quick Presets */}
              <div className="space-y-2 pt-2 border-t border-slate-800/80">
                <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 block">
                  Defensive Triage Demonstration Presets
                </span>
                <div className="grid grid-cols-1 gap-2">
                  {PRESET_URLS.map((preset, idx) => (
                    <button
                      key={idx}
                      type="button"
                      onClick={() => handleSelectPreset(preset)}
                      className="w-full text-left p-2.5 rounded-lg bg-slate-950/70 border border-slate-800 hover:border-cyan-500/50 hover:bg-slate-900/80 transition-all flex items-center justify-between gap-3 group"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-2">
                          <span className="text-xs font-medium text-slate-200 group-hover:text-cyan-300 truncate">
                            {preset.label}
                          </span>
                          <span className={`px-1.5 py-0.5 rounded text-[9px] font-mono font-bold uppercase border ${preset.badgeColor}`}>
                            {preset.badge}
                          </span>
                        </div>
                        <span className="text-[11px] font-mono text-slate-500 block truncate mt-0.5">
                          {preset.url}
                        </span>
                      </div>
                      <ExternalLink className="w-3.5 h-3.5 text-slate-600 group-hover:text-cyan-400 flex-shrink-0" />
                    </button>
                  ))}
                </div>
              </div>

              {/* Strict Defensive Offline Guarantee */}
              <div className="p-3.5 rounded-xl bg-cyan-950/20 border border-cyan-500/30 text-xs text-cyan-300 space-y-1.5">
                <div className="flex items-center gap-2 font-semibold text-cyan-200">
                  <Shield className="w-4 h-4 text-cyan-400 flex-shrink-0" />
                  <span>Strict Defensive Guarantee: 100% Static Offline Evaluation</span>
                </div>
                <p className="text-[11px] text-cyan-300/90 leading-relaxed pl-6">
                  PhishGuard AI analyzes URL lexical syntax, domain tokens, and heuristics in memory. It <strong>never</strong> contacts target servers, sends HTTP requests, resolves DNS, follows redirects, or executes scripts.
                </p>
              </div>

              <div className="flex gap-2.5 pt-1">
                <Button
                  type="submit"
                  variant="cyber"
                  size="lg"
                  className="w-full"
                  isLoading={isScanning}
                  leftIcon={<Search className="w-4 h-4" />}
                >
                  {isScanning ? 'Evaluating Lexical & Domain Signals...' : 'Analyze URL Threats'}
                </Button>
                {url && (
                  <Button
                    type="button"
                    variant="ghost"
                    size="lg"
                    onClick={() => setUrl('')}
                  >
                    Clear
                  </Button>
                )}
              </div>
            </form>
          </Card>
        </div>

        {/* Results Column */}
        <div className="lg:col-span-6 space-y-4">
          {isScanning ? (
            /* Animated Loading Scanner State */
            <Card className="h-full min-h-[460px] flex flex-col items-center justify-center text-center p-8 border-cyan-500/30 bg-slate-950/90">
              <div className="relative w-20 h-20 mb-5">
                <div className="absolute inset-0 rounded-full border-2 border-cyan-500/20 animate-ping" />
                <div className="absolute inset-2 rounded-full border-2 border-dashed border-cyan-400 animate-spin" />
                <div className="absolute inset-0 flex items-center justify-center text-cyan-400">
                  <Globe className="w-8 h-8" />
                </div>
              </div>
              <h3 className="text-base font-bold text-slate-100">
                Inspecting URL Syntax & Domain Heuristics...
              </h3>
              <p className="text-xs text-slate-400 max-w-sm mt-1.5 leading-relaxed">
                Evaluating registered domains, typosquatting permutations, Punycode homoglyphs, misleading userinfo prefixes, and transport encryption state.
              </p>
              <div className="mt-6 flex items-center gap-2 px-3 py-1.5 rounded-full bg-slate-900 border border-slate-800 text-[11px] font-mono text-cyan-400">
                <Layers className="w-3.5 h-3.5 animate-pulse" />
                <span>Lexical Analysis Pipeline Active</span>
              </div>
            </Card>
          ) : result ? (
            /* Comprehensive URL Threat Report */
            <div className="space-y-4 animate-in fade-in duration-300">
              {/* Score & Verdict Card */}
              <Card
                title={
                  <div className="flex items-center justify-between w-full">
                    <span className="flex items-center gap-2">
                      <ShieldAlert className="w-4 h-4 text-cyan-400" />
                      <span>URL Phishing Risk Assessment</span>
                    </span>
                    <VerdictBadge verdict={result.verdict} />
                  </div>
                }
                glow={result.risk_level === 'Critical' || result.risk_level === 'High' ? 'red' : result.risk_level === 'Moderate' ? 'purple' : 'cyan'}
              >
                <div className="flex flex-col sm:flex-row items-center justify-around gap-6 py-2">
                  <RiskScoreGauge
                    score={result.risk_score}
                    riskLevel={result.risk_level === 'Critical' || result.risk_level === 'High' ? 'High' : (result.risk_level === 'Moderate' ? 'Medium' : 'Low')}
                    size={170}
                  />

                  <div className="space-y-2.5 text-left flex-1 min-w-0">
                    <div>
                      <span className="text-[10px] uppercase font-mono text-slate-400 block">
                        Threat Classification
                      </span>
                      <span className="text-base font-bold text-slate-100 block truncate">
                        {result.threat_category}
                      </span>
                    </div>

                    <div className="flex items-center gap-3">
                      <div>
                        <span className="text-[10px] uppercase font-mono text-slate-400 block">
                          Risk Level
                        </span>
                        <RiskBadge risk={result.risk_level} />
                      </div>
                      <div>
                        <span className="text-[10px] uppercase font-mono text-slate-400 block">
                          Confidence
                        </span>
                        <span className="text-xs font-semibold font-mono text-cyan-300">
                          {result.confidence}
                        </span>
                      </div>
                    </div>

                    <div className="pt-2 border-t border-slate-800">
                      <p className="text-xs text-slate-300 leading-relaxed">
                        {result.detailed_verdict}
                      </p>
                    </div>
                  </div>
                </div>

                {/* Normalized URL Display */}
                <div className="mt-3 pt-3 border-t border-slate-800/80">
                  <div className="flex items-center justify-between gap-2 p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                    <div className="min-w-0 flex-1">
                      <span className="text-[10px] uppercase font-mono text-slate-500 block">Normalized Destination URL</span>
                      <span className="text-xs font-mono text-cyan-300 truncate block">
                        {result.normalized_url}
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleCopy(result.normalized_url, 'Normalized URL')}
                      className="p-1.5 rounded text-slate-400 hover:text-slate-100 hover:bg-slate-800 transition-colors"
                      title="Copy normalized URL"
                    >
                      <Copy className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              </Card>

              {/* Domain & Protocol Telemetry Grid */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                {/* Domain Inspection Card */}
                <Card
                  title={
                    <div className="flex items-center gap-2 text-xs">
                      <Globe className="w-3.5 h-3.5 text-cyan-400" />
                      <span>Domain & Host Architecture</span>
                    </div>
                  }
                  className="p-3.5"
                >
                  <div className="space-y-2 text-xs">
                    <div>
                      <span className="text-[10px] uppercase font-mono text-slate-500 block">Hostname</span>
                      <span className="font-mono font-bold text-slate-200 break-all">{result.domain_details.domain}</span>
                    </div>

                    <div>
                      <span className="text-[10px] uppercase font-mono text-slate-500 block">Registered Domain (eTLD+1)</span>
                      <span className="font-mono text-cyan-300">{result.domain_details.registered_domain || 'N/A'}</span>
                    </div>

                    {result.domain_details.subdomains.length > 0 && (
                      <div>
                        <span className="text-[10px] uppercase font-mono text-slate-500 block">Subdomains ({result.domain_details.subdomain_count})</span>
                        <div className="flex flex-wrap gap-1 mt-0.5">
                          {result.domain_details.subdomains.map((sub, i) => (
                            <span key={i} className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-800 font-mono text-[10px] text-slate-300">
                              {sub}
                            </span>
                          ))}
                        </div>
                      </div>
                    )}

                    <div className="pt-2 border-t border-slate-800/80 flex flex-wrap gap-2 text-[10px] font-mono">
                      {result.domain_details.is_ip && (
                        <span className="px-2 py-0.5 rounded bg-rose-950/60 border border-rose-800/60 text-rose-300">
                          Raw IP Destination
                        </span>
                      )}
                      {result.domain_details.is_punycode && (
                        <span className="px-2 py-0.5 rounded bg-amber-950/60 border border-amber-800/60 text-amber-300">
                          Punycode (xn--)
                        </span>
                      )}
                      {result.domain_details.is_shortener && (
                        <span className="px-2 py-0.5 rounded bg-purple-950/60 border border-purple-800/60 text-purple-300">
                          URL Shortener
                        </span>
                      )}
                      {result.domain_details.has_lookalike_brand && (
                        <span className="px-2 py-0.5 rounded bg-rose-950/60 border border-rose-800/60 text-rose-300">
                          Mimics {result.domain_details.brand_target}
                        </span>
                      )}
                    </div>
                  </div>
                </Card>

                {/* Protocol & Structure Card */}
                <Card
                  title={
                    <div className="flex items-center gap-2 text-xs">
                      {result.protocol_details.is_https ? (
                        <Lock className="w-3.5 h-3.5 text-emerald-400" />
                      ) : result.protocol_details.is_http ? (
                        <Unlock className="w-3.5 h-3.5 text-rose-400" />
                      ) : (
                        <HelpCircle className="w-3.5 h-3.5 text-slate-400" />
                      )}
                      <span>Transport & Syntax Architecture</span>
                    </div>
                  }
                  className="p-3.5"
                >
                  <div className="space-y-2 text-xs">
                    <div>
                      <span className="text-[10px] uppercase font-mono text-slate-500 block">Stated Protocol</span>
                      <span className={`font-mono font-bold ${result.protocol_details.is_https ? 'text-emerald-400' : result.protocol_details.is_http ? 'text-rose-400' : 'text-slate-400'}`}>
                        {result.protocol_details.transport_security}
                      </span>
                    </div>

                    <p className="text-[11px] text-slate-400 leading-relaxed bg-slate-950/60 p-2 rounded border border-slate-800/60">
                      {result.protocol_details.explanation}
                    </p>

                    <div className="pt-2 border-t border-slate-800/80 grid grid-cols-2 gap-2 text-[11px] font-mono text-slate-400">
                      <div>
                        <span className="text-[9px] uppercase text-slate-500 block">Length</span>
                        <span>{result.structure_details.url_length} chars</span>
                      </div>
                      <div>
                        <span className="text-[9px] uppercase text-slate-500 block">Path Depth</span>
                        <span>{result.structure_details.path_depth} segments</span>
                      </div>
                    </div>
                  </div>
                </Card>
              </div>

              {/* Detected Indicators Card */}
              <Card
                title={
                  <div className="flex items-center gap-2">
                    <AlertTriangle className="w-4 h-4 text-amber-400" />
                    <span>Identified Risk Indicators ({result.detected_indicators.length})</span>
                  </div>
                }
                subtitle="Transparent heuristic contributions to the total risk score"
              >
                {result.detected_indicators.length === 0 ? (
                  <div className="p-3 rounded-lg bg-emerald-950/20 border border-emerald-900/30 text-xs text-emerald-300 flex items-center gap-2">
                    <CheckCircle2 className="w-4 h-4 text-emerald-400 flex-shrink-0" />
                    <span>No suspicious indicators detected. The URL string conforms to normal legitimate syntax.</span>
                  </div>
                ) : (
                  <div className="space-y-2">
                    {result.detected_indicators.map((ind, i) => (
                      <div
                        key={i}
                        className={`p-3 rounded-xl border text-xs leading-relaxed space-y-1 ${
                          ind.severity === 'CRITICAL' || ind.severity === 'HIGH'
                            ? 'bg-rose-950/25 border-rose-900/40 text-rose-200'
                            : ind.severity === 'MEDIUM'
                            ? 'bg-amber-950/25 border-amber-900/40 text-amber-200'
                            : 'bg-slate-900/80 border-slate-800 text-slate-300'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2 flex-wrap">
                          <div className="flex items-center gap-2">
                            <span
                              className={`px-1.5 py-0.5 rounded text-[10px] font-bold font-mono uppercase ${
                                ind.severity === 'CRITICAL' || ind.severity === 'HIGH'
                                  ? 'bg-rose-900/80 text-rose-300 border border-rose-700/60'
                                  : ind.severity === 'MEDIUM'
                                  ? 'bg-amber-900/80 text-amber-300 border border-amber-700/60'
                                  : 'bg-slate-800 text-slate-400 border border-slate-700'
                              }`}
                            >
                              {ind.severity}
                            </span>
                            <span className="font-semibold text-slate-100">{ind.name}</span>
                          </div>
                          {ind.score_impact > 0 && (
                            <span className="font-mono text-[11px] font-bold text-cyan-400">
                              +{ind.score_impact} pts
                            </span>
                          )}
                        </div>

                        <p className="text-slate-300 text-[11px] leading-relaxed pt-0.5">
                          {ind.explanation}
                        </p>

                        {ind.evidence && (
                          <div className="pt-1 text-[11px] font-mono text-slate-400">
                            <span className="text-slate-500">Evidence: </span>
                            <span className="text-amber-300/90 break-all">{ind.evidence}</span>
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </Card>

              {/* Defensive Recommendations */}
              <Card
                title={
                  <div className="flex items-center gap-2">
                    <CheckCircle2 className="w-4 h-4 text-cyan-400" />
                    <span>Defensive Containment Recommendations</span>
                  </div>
                }
              >
                <div className="space-y-1.5">
                  {result.recommendations.map((rec, i) => (
                    <div
                      key={i}
                      className="p-2.5 rounded-lg bg-slate-950/60 border border-slate-800/80 text-xs text-slate-300 leading-snug flex items-start gap-2"
                    >
                      <span className="text-cyan-400 font-bold font-mono text-xs mt-0.5">#{i + 1}</span>
                      <span>{rec}</span>
                    </div>
                  ))}
                </div>
              </Card>

              {/* Static Analysis Limitations & Mandatory Disclaimer Banner */}
              <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 text-xs space-y-2">
                <div className="flex items-center gap-2 font-semibold text-slate-300">
                  <Info className="w-4 h-4 text-slate-400 flex-shrink-0" />
                  <span>Defensive Limitations & Disclaimer</span>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800/80 text-amber-300 font-mono text-[11px] leading-relaxed">
                  ⚠️ {result.disclaimer}
                </div>
                <ul className="space-y-1 text-slate-400 text-[11px] list-disc list-inside">
                  {result.limitations.map((lim, idx) => (
                    <li key={idx} className="leading-relaxed">{lim}</li>
                  ))}
                </ul>
              </div>

              {/* AI Assistant Callout */}
              <div className="pt-1">
                <Button
                  variant="cyber"
                  size="md"
                  className="w-full"
                  leftIcon={<MessageSquare className="w-4 h-4" />}
                  onClick={() =>
                    navigateToAssistantWithAnalysis({
                      id: result.id,
                      analysis_type: 'website',
                      name: result.name,
                      input_summary: `Static analysis of URL ${result.normalized_url}. Domain: ${result.domain_details.domain}. Verdict: ${result.verdict}.`,
                      risk_score: result.risk_score,
                      risk_level: result.risk_level === 'Critical' ? 'High' : (result.risk_level === 'Moderate' ? 'Medium' : result.risk_level as any),
                      threat_category: result.threat_category,
                      verdict: result.verdict === 'Critical Risk' || result.verdict === 'High Risk' ? 'Malicious' : (result.verdict === 'Suspicious' ? 'Suspicious' : 'Clean'),
                      indicators: result.detected_indicators.map((ind) => `[${ind.category}] ${ind.name}: ${ind.explanation}`),
                      recommendations: result.recommendations,
                      created_at: result.created_at,
                    })
                  }
                >
                  Consult AI Security Assistant with this URL Dossier
                </Button>
              </div>
            </div>
          ) : (
            /* Awaiting Input State */
            <Card className="h-full min-h-[460px] flex flex-col items-center justify-center text-center p-8 border-dashed border-slate-800">
              <div className="w-16 h-16 rounded-2xl bg-slate-900/80 border border-slate-800 flex items-center justify-center text-slate-500 mb-4">
                <Sparkles className="w-8 h-8 text-cyan-400/50" />
              </div>
              <h3 className="text-base font-semibold text-slate-200">Awaiting Target URL</h3>
              <p className="text-xs text-slate-400 max-w-sm mt-1.5 leading-relaxed">
                Provide a website URL or select a defensive triage preset on the left to evaluate syntax, domain reputation flags, Punycode, and brand impersonation offline.
              </p>
              <div className="mt-6 flex flex-wrap justify-center gap-2 text-[11px] text-slate-500">
                <span className="px-2.5 py-1 rounded-md bg-slate-900 border border-slate-800 flex items-center gap-1">
                  <Lock className="w-3 h-3 text-cyan-400" /> Protocol Scheme
                </span>
                <span className="px-2.5 py-1 rounded-md bg-slate-900 border border-slate-800 flex items-center gap-1">
                  <Globe className="w-3 h-3 text-purple-400" /> Domain & eTLD+1
                </span>
                <span className="px-2.5 py-1 rounded-md bg-slate-900 border border-slate-800 flex items-center gap-1">
                  <AlertTriangle className="w-3 h-3 text-amber-400" /> Typosquatting
                </span>
                <span className="px-2.5 py-1 rounded-md bg-slate-900 border border-slate-800 flex items-center gap-1">
                  <ShieldAlert className="w-3 h-3 text-rose-400" /> Userinfo @ Attack
                </span>
              </div>
            </Card>
          )}
        </div>
      </div>
    </div>
  );
};
