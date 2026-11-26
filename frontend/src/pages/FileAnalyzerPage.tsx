import React, { useState } from 'react';
import { Card } from '../components/ui/Card';
import { FileUploadArea } from '../components/ui/Input';
import { Button } from '../components/ui/Button';
import { RiskBadge, VerdictBadge } from '../components/ui/Badge';
import { RiskScoreGauge } from '../components/common/RiskScoreGauge';
import { useToast } from '../context/ToastContext';
import { useNavigation } from '../context/NavigationContext';
import { api } from '../services/api';
import type { FileAnalysisResult, FileIndicatorItem } from '../types';
import {
  FileCode2,
  Shield,
  Search,
  CheckCircle2,
  AlertTriangle,
  AlertOctagon,
  MessageSquare,
  Sparkles,
  Hash,
  FileWarning,
  Copy,
  Check,
  Layers,
  FileText,
  Archive,
  Info,
  ShieldAlert,
  FileSpreadsheet,
  Image as ImageIcon,
  RotateCcw,
  Binary,
} from 'lucide-react';

export const FileAnalyzerPage: React.FC = () => {
  const { showToast } = useToast();
  const { navigateToAssistantWithAnalysis } = useNavigation();

  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [fileSha256, setFileSha256] = useState<string>('');
  const [copiedHash, setCopiedHash] = useState(false);
  const [isScanning, setIsScanning] = useState(false);
  const [result, setResult] = useState<FileAnalysisResult | null>(null);

  // Helper to compute genuine SHA-256 in browser for preview
  const computeClientHash = async (file: File) => {
    try {
      const buffer = await file.arrayBuffer();
      const hashBuffer = await crypto.subtle.digest('SHA-256', buffer);
      const hashArray = Array.from(new Uint8Array(hashBuffer));
      const hashHex = hashArray.map((b) => b.toString(16).padStart(2, '0')).join('');
      setFileSha256(hashHex);
    } catch {
      setFileSha256('');
    }
  };

  const handleFileSelect = (file: File) => {
    // Client-side validation: Max 10 MB
    if (file.size > 10 * 1024 * 1024) {
      showToast({
        title: 'File Too Large',
        message: `File size exceeds 10 MB limit (${(file.size / (1024 * 1024)).toFixed(2)} MB).`,
        type: 'error',
      });
      return;
    }

    if (file.size === 0) {
      showToast({
        title: 'Empty File',
        message: 'The selected file is 0 bytes. Please select a valid file.',
        type: 'warning',
      });
      return;
    }

    setSelectedFile(file);
    computeClientHash(file);
    setResult(null);
  };

  const handleRunScan = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    if (!selectedFile) {
      showToast({
        title: 'No File Selected',
        message: 'Please choose or drag a file to inspect.',
        type: 'warning',
      });
      return;
    }

    setIsScanning(true);
    setResult(null);

    const formData = new FormData();
    formData.append('file', selectedFile);

    try {
      const response = await api.analyzeFile(formData);
      setResult(response);
      showToast({
        title: 'Analysis Complete',
        message: `Static inspection finished for ${response.name} (${response.risk_level} Risk).`,
        type: response.risk_level === 'Critical' || response.risk_level === 'High' ? 'error' : 'success',
      });
    } catch (err: any) {
      showToast({
        title: 'Scan Error',
        message: err.message || 'File inspection failed. Ensure the format is supported.',
        type: 'error',
      });
    } finally {
      setIsScanning(false);
    }
  };

  const handleCopyHash = (hash: string) => {
    navigator.clipboard.writeText(hash);
    setCopiedHash(true);
    setTimeout(() => setCopiedHash(false), 2000);
    showToast({
      title: 'Hash Copied',
      message: 'SHA-256 cryptographic hash copied to clipboard.',
      type: 'info',
    });
  };

  const handleReset = () => {
    setSelectedFile(null);
    setFileSha256('');
    setResult(null);
  };

  const getFormatIcon = (format: string) => {
    const fmt = format.toUpperCase();
    if (fmt === 'PDF') return <FileText className="w-4 h-4 text-rose-400" />;
    if (fmt === 'DOCX' || fmt === 'DOCM') return <FileCode2 className="w-4 h-4 text-blue-400" />;
    if (fmt === 'XLSX') return <FileSpreadsheet className="w-4 h-4 text-emerald-400" />;
    if (fmt === 'TXT' || fmt === 'CSV') return <FileText className="w-4 h-4 text-cyan-400" />;
    if (fmt === 'PNG' || fmt === 'JPEG' || fmt === 'JPG') return <ImageIcon className="w-4 h-4 text-purple-400" />;
    if (fmt === 'ZIP') return <Archive className="w-4 h-4 text-amber-400" />;
    return <FileCode2 className="w-4 h-4 text-slate-400" />;
  };

  const getSeverityStyle = (severity: string) => {
    switch (severity.toUpperCase()) {
      case 'CRITICAL':
        return 'text-rose-400 bg-rose-950/60 border-rose-800/80';
      case 'HIGH':
        return 'text-red-400 bg-red-950/50 border-red-800/70';
      case 'MEDIUM':
        return 'text-amber-400 bg-amber-950/50 border-amber-800/70';
      case 'LOW':
        return 'text-emerald-400 bg-emerald-950/50 border-emerald-800/70';
      default:
        return 'text-slate-400 bg-slate-900 border-slate-800';
    }
  };

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="pb-3 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
              <FileCode2 className="w-4 h-4" />
            </div>
            <h1 className="text-2xl font-extrabold text-slate-100 tracking-tight">
              Universal File Threat Analyzer
            </h1>
          </div>
          <p className="text-xs sm:text-sm text-slate-400 mt-1">
            Defensive static inspection for documents, spreadsheets, images, and archives. Strictly offline with zero file execution.
          </p>
        </div>

        {result && (
          <Button
            variant="outline"
            size="sm"
            onClick={handleReset}
            leftIcon={<RotateCcw className="w-3.5 h-3.5" />}
          >
            Inspect Another File
          </Button>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left Column: Upload & Configuration */}
        <div className="lg:col-span-5 space-y-5">
          <Card
            title="Static File Inspection Sandbox"
            subtitle="Supported: PDF, DOCX, DOCM, XLSX, TXT, CSV, PNG, JPG, ZIP (Max 10 MB)"
          >
            <form onSubmit={handleRunScan} className="space-y-4">
              <FileUploadArea
                label="Target File for Static Inspection"
                accept=".pdf,.docx,.docm,.xlsx,.txt,.csv,.png,.jpg,.jpeg,.zip"
                helperText="Drag & drop file or click to browse (Max 10 MB)"
                selectedFileName={selectedFile?.name || null}
                onFileSelect={handleFileSelect}
              />

              {selectedFile && (
                <div className="p-3.5 rounded-xl bg-slate-950/70 border border-slate-800 text-xs space-y-2.5">
                  <div className="flex items-center justify-between text-slate-300">
                    <span className="text-slate-400 font-mono">Filename:</span>
                    <span className="font-semibold text-slate-200 truncate max-w-[200px]" title={selectedFile.name}>
                      {selectedFile.name}
                    </span>
                  </div>
                  <div className="flex items-center justify-between text-slate-300">
                    <span className="text-slate-400 font-mono">File Size:</span>
                    <span className="font-semibold">
                      {selectedFile.size < 1024 * 1024
                        ? `${(selectedFile.size / 1024).toFixed(2)} KB`
                        : `${(selectedFile.size / (1024 * 1024)).toFixed(2)} MB`}
                    </span>
                  </div>

                  {fileSha256 && (
                    <div className="flex flex-col gap-1 text-slate-300">
                      <div className="flex items-center justify-between">
                        <span className="text-slate-400 font-mono flex items-center gap-1">
                          <Hash className="w-3.5 h-3.5 text-cyan-400" /> SHA-256 Checksum:
                        </span>
                        <button
                          type="button"
                          onClick={() => handleCopyHash(fileSha256)}
                          className="text-[10px] text-cyan-400 hover:text-cyan-300 flex items-center gap-1 font-mono transition-colors"
                        >
                          {copiedHash ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                          {copiedHash ? 'Copied' : 'Copy'}
                        </button>
                      </div>
                      <span className="font-mono text-[11px] text-cyan-300 bg-slate-900/90 p-2 rounded border border-slate-800 break-all select-all">
                        {fileSha256}
                      </span>
                    </div>
                  )}
                </div>
              )}

              {/* Zero-Execution Defensive Guarantee Banner */}
              <div className="p-3.5 rounded-xl bg-cyan-950/20 border border-cyan-500/20 text-xs text-cyan-300 flex items-start gap-2.5">
                <Shield className="w-4 h-4 text-cyan-400 mt-0.5 flex-shrink-0" />
                <p className="leading-relaxed">
                  <strong>Defensive Guarantee</strong>: Analysis is strictly static in memory. Uploaded files are never executed, scripts are not detonated, and extracted URLs are never visited.
                </p>
              </div>

              <Button
                type="submit"
                variant="cyber"
                size="lg"
                className="w-full"
                isLoading={isScanning}
                disabled={!selectedFile || isScanning}
                leftIcon={<Search className="w-4 h-4" />}
              >
                {isScanning ? 'Executing Static Structural Analysis...' : 'Run Static File Analysis'}
              </Button>
            </form>
          </Card>

          {/* Supported File Inspection Capabilities */}
          <Card
            title="Inspection Capabilities"
            subtitle="Pre-execution structural threat heuristics"
          >
            <div className="space-y-2 text-xs">
              <div className="p-2.5 rounded-lg bg-slate-950/60 border border-slate-800/80 flex items-start gap-2.5">
                <FileCode2 className="w-4 h-4 text-blue-400 mt-0.5 flex-shrink-0" />
                <div>
                  <span className="font-semibold text-slate-200">Office & Macros (.docx, .docm, .xlsx)</span>
                  <p className="text-slate-400 text-[11px] mt-0.5">
                    Detects hidden VBA macros, remote template injection, external relationships, and formula injection (DDE/WEBSERVICE).
                  </p>
                </div>
              </div>

              <div className="p-2.5 rounded-lg bg-slate-950/60 border border-slate-800/80 flex items-start gap-2.5">
                <FileText className="w-4 h-4 text-rose-400 mt-0.5 flex-shrink-0" />
                <div>
                  <span className="font-semibold text-slate-200">PDF Document Security (.pdf)</span>
                  <p className="text-slate-400 text-[11px] mt-0.5">
                    Scans for dangerous execution actions (/Launch), embedded JavaScript (/JS), attachments, and external URI hyperlinks.
                  </p>
                </div>
              </div>

              <div className="p-2.5 rounded-lg bg-slate-950/60 border border-slate-800/80 flex items-start gap-2.5">
                <Archive className="w-4 h-4 text-amber-400 mt-0.5 flex-shrink-0" />
                <div>
                  <span className="font-semibold text-slate-200">ZIP Archive Safety (.zip)</span>
                  <p className="text-slate-400 text-[11px] mt-0.5">
                    Safe traversal inspection (Zip Slip), decompression ratio limits (Zip Bomb), double extensions, and executable file masking.
                  </p>
                </div>
              </div>

              <div className="p-2.5 rounded-lg bg-slate-950/60 border border-slate-800/80 flex items-start gap-2.5">
                <ImageIcon className="w-4 h-4 text-purple-400 mt-0.5 flex-shrink-0" />
                <div>
                  <span className="font-semibold text-slate-200">Images & Steganography (.png, .jpg)</span>
                  <p className="text-slate-400 text-[11px] mt-0.5">
                    Validates image chunk headers, checks EXIF metadata, and detects trailing payload bytes appended after official image termination markers.
                  </p>
                </div>
              </div>
            </div>
          </Card>
        </div>

        {/* Right Column: Live Analysis Results */}
        <div className="lg:col-span-7">
          {result ? (
            <div className="space-y-5 animate-fade-in">
              {/* Verdict Header Card */}
              <Card
                title={
                  <div className="flex items-center justify-between w-full">
                    <span className="flex items-center gap-2">
                      <Shield className="w-4 h-4 text-cyan-400" />
                      <span>Static File Threat Verdict</span>
                    </span>
                    <VerdictBadge verdict={result.verdict} />
                  </div>
                }
                subtitle={`SHA-256: ${result.metadata.sha256.substring(0, 16)}...`}
                glow={result.risk_level === 'Critical' || result.risk_level === 'High' ? 'red' : undefined}
              >
                <div className="grid grid-cols-1 md:grid-cols-12 gap-5 items-center">
                  <div className="md:col-span-5 flex justify-center py-2">
                    <RiskScoreGauge
                      score={result.risk_score}
                      riskLevel={
                        result.risk_level === 'Critical'
                          ? 'High'
                          : result.risk_level === 'Moderate'
                          ? 'Medium'
                          : (result.risk_level as any)
                      }
                      size={170}
                    />
                  </div>

                  <div className="md:col-span-7 space-y-3">
                    <div className="flex items-center justify-between">
                      <span className="text-xs text-slate-400 font-mono uppercase tracking-wider">Classification</span>
                      <RiskBadge risk={result.risk_level} />
                    </div>

                    <div>
                      <span className="text-xs text-slate-400 font-mono uppercase tracking-wider block">Threat Category</span>
                      <p className="text-sm font-bold text-slate-200 mt-0.5">{result.threat_category}</p>
                    </div>

                    <div>
                      <span className="text-xs text-slate-400 font-mono uppercase tracking-wider block">Verdict Explanation</span>
                      <p className="text-xs text-slate-300 leading-relaxed mt-1">{result.detailed_verdict}</p>
                    </div>
                  </div>
                </div>
              </Card>

              {/* File Metadata & Forensic Dossier Card */}
              <Card
                title={
                  <div className="flex items-center gap-2">
                    <Layers className="w-4 h-4 text-cyan-400" />
                    <span>Forensic Container Metadata</span>
                  </div>
                }
                subtitle="Static byte signature and container structure details"
              >
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                  <div className="p-3 rounded-xl bg-slate-950/60 border border-slate-800/80 space-y-1">
                    <span className="text-slate-400 font-mono block">Detected Format</span>
                    <div className="flex items-center gap-2 font-semibold text-slate-200">
                      {getFormatIcon(result.metadata.detected_format)}
                      <span>{result.metadata.detected_format}</span>
                      <span className="text-[11px] text-slate-500 font-normal">
                        (Claimed: {result.metadata.claimed_extension || 'none'})
                      </span>
                    </div>
                  </div>

                  <div className="p-3 rounded-xl bg-slate-950/60 border border-slate-800/80 space-y-1">
                    <span className="text-slate-400 font-mono block">Container Size</span>
                    <span className="font-semibold text-slate-200 font-mono">
                      {result.metadata.file_size_formatted} ({result.metadata.file_size_bytes.toLocaleString()} bytes)
                    </span>
                  </div>

                  <div className="p-3 rounded-xl bg-slate-950/60 border border-slate-800/80 space-y-1">
                    <span className="text-slate-400 font-mono block">Magic Byte Signature</span>
                    <span className="font-semibold text-slate-200 font-mono text-[11px]">
                      {result.metadata.magic_signature}
                    </span>
                  </div>

                  <div className="p-3 rounded-xl bg-slate-950/60 border border-slate-800/80 space-y-1">
                    <span className="text-slate-400 font-mono block">Signature / Ext Mismatch</span>
                    <span
                      className={`font-semibold font-mono text-[11px] ${
                        result.metadata.is_extension_mismatch ? 'text-rose-400' : 'text-emerald-400'
                      }`}
                    >
                      {result.metadata.is_extension_mismatch ? '⚠️ Mismatch Detected' : '✅ Consistent'}
                    </span>
                  </div>
                </div>

                {/* Format-Specific Metadata Details */}
                {Object.keys(result.metadata.format_specific_metadata || {}).length > 0 && (
                  <div className="mt-3 p-3 rounded-xl bg-slate-950/80 border border-slate-800 text-xs space-y-2">
                    <span className="text-slate-400 font-mono uppercase tracking-wider block text-[10px]">
                      {result.metadata.detected_format} Structural Properties
                    </span>
                    <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                      {Object.entries(result.metadata.format_specific_metadata).map(([k, v]) => (
                        <div key={k} className="p-2 rounded bg-slate-900 border border-slate-800/80">
                          <span className="text-[10px] text-slate-400 font-mono block truncate" title={k}>
                            {k.replace(/_/g, ' ')}
                          </span>
                          <span className="font-mono text-[11px] text-cyan-300 font-semibold truncate block">
                            {typeof v === 'boolean' ? (v ? 'Yes' : 'No') : String(v)}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </Card>

              {/* Detected Threat Indicators */}
              <Card
                title={
                  <div className="flex items-center justify-between w-full">
                    <span className="flex items-center gap-2">
                      <AlertTriangle className="w-4 h-4 text-amber-400" />
                      <span>Detected Threat Indicators</span>
                    </span>
                    <span className="text-xs font-mono text-slate-400">
                      {result.detected_indicators.length} Finding(s)
                    </span>
                  </div>
                }
                subtitle="Structural anomalies, injection patterns, and macro indicators"
              >
                {result.detected_indicators.length === 0 ? (
                  <div className="p-4 rounded-xl bg-emerald-950/20 border border-emerald-500/20 text-xs text-emerald-300 flex items-center gap-3">
                    <CheckCircle2 className="w-5 h-5 text-emerald-400 flex-shrink-0" />
                    <div>
                      <p className="font-semibold">No Suspicious Indicators Detected</p>
                      <p className="text-emerald-400/80 text-[11px] mt-0.5">
                        Static structural analysis did not identify any known macro injection vectors, payload masks, or archive anomalies.
                      </p>
                    </div>
                  </div>
                ) : (
                  <div className="space-y-2.5">
                    {result.detected_indicators.map((ind: FileIndicatorItem, idx: number) => (
                      <div
                        key={idx}
                        className="p-3.5 rounded-xl bg-slate-950/70 border border-slate-800 space-y-1.5"
                      >
                        <div className="flex items-start justify-between gap-2">
                          <div className="flex items-center gap-2 flex-wrap">
                            <span
                              className={`text-[10px] font-mono px-2 py-0.5 rounded border uppercase font-bold ${getSeverityStyle(
                                ind.severity
                              )}`}
                            >
                              {ind.severity}
                            </span>
                            <span className="text-xs font-semibold text-slate-100">{ind.name}</span>
                          </div>
                          <span className="text-[10px] font-mono text-slate-400 bg-slate-900 px-2 py-0.5 rounded border border-slate-800 flex-shrink-0">
                            +{ind.score_impact} pts
                          </span>
                        </div>

                        <p className="text-slate-300 text-xs leading-relaxed">{ind.explanation}</p>

                        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 pt-1 text-[11px] text-slate-400 font-mono">
                          <span>
                            Method: <strong className="text-slate-300">{ind.detection_method}</strong>
                          </span>
                          <span className="text-slate-500">Category: {ind.category}</span>
                        </div>

                        {ind.evidence && (
                          <div className="mt-1.5 p-2 rounded bg-slate-900 border border-slate-800/80 text-[11px] font-mono text-amber-300 break-all select-all">
                            <span className="text-slate-500 select-none">Evidence: </span>
                            {ind.evidence}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </Card>

              {/* Defensive Containment Recommendations */}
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

              {/* Static Analysis Limitations & Defensive Disclaimer */}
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
                    <li key={idx} className="leading-relaxed">
                      {lim}
                    </li>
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
                      analysis_type: 'file',
                      name: result.name,
                      input_summary: `Static analysis of file '${result.name}' (${result.metadata.detected_format}, ${result.metadata.file_size_formatted}, SHA-256: ${result.metadata.sha256.substring(0, 16)}...). Verdict: ${result.verdict}.`,
                      risk_score: result.risk_score,
                      risk_level:
                        result.risk_level === 'Critical'
                          ? 'High'
                          : result.risk_level === 'Moderate'
                          ? 'Medium'
                          : (result.risk_level as any),
                      threat_category: result.threat_category,
                      verdict:
                        result.risk_score >= 50
                          ? 'Malicious'
                          : result.risk_score >= 25
                          ? 'Suspicious'
                          : 'Clean',
                      indicators: result.detected_indicators.map(
                        (ind) => `[${ind.category}] ${ind.name} [${ind.severity}]: ${ind.explanation}`
                      ),
                      recommendations: result.recommendations,
                      created_at: result.created_at,
                    })
                  }
                >
                  Consult AI Security Assistant with this File Dossier
                </Button>
              </div>
            </div>
          ) : (
            /* Awaiting File State */
            <Card className="h-full min-h-[460px] flex flex-col items-center justify-center text-center p-8 border-dashed border-slate-800">
              <div className="w-16 h-16 rounded-2xl bg-slate-900/80 border border-slate-800 flex items-center justify-center text-slate-500 mb-4">
                <Sparkles className="w-8 h-8 text-cyan-400/50" />
              </div>
              <h3 className="text-base font-semibold text-slate-200">Awaiting File Payload</h3>
              <p className="text-xs text-slate-400 max-w-sm mt-1.5 leading-relaxed">
                Drop any supported document, spreadsheet, image, or ZIP archive to inspect container structures, formula injections, and macro indicators offline.
              </p>
              <div className="mt-6 flex flex-wrap justify-center gap-2 text-[11px] text-slate-500">
                <span className="px-2.5 py-1 rounded-md bg-slate-900 border border-slate-800 flex items-center gap-1">
                  <Binary className="w-3 h-3 text-cyan-400" /> Magic Signature
                </span>
                <span className="px-2.5 py-1 rounded-md bg-slate-900 border border-slate-800 flex items-center gap-1">
                  <FileCode2 className="w-3 h-3 text-blue-400" /> Macro Project
                </span>
                <span className="px-2.5 py-1 rounded-md bg-slate-900 border border-slate-800 flex items-center gap-1">
                  <Archive className="w-3 h-3 text-amber-400" /> Zip Slip Check
                </span>
                <span className="px-2.5 py-1 rounded-md bg-slate-900 border border-slate-800 flex items-center gap-1">
                  <ShieldAlert className="w-3 h-3 text-rose-400" /> DDE Injection
                </span>
              </div>
            </Card>
          )}
        </div>
      </div>
    </div>
  );
};
