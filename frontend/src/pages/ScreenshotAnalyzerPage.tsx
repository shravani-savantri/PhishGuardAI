import React, { useState, useRef } from 'react';
import { Card } from '../components/ui/Card';
import { TextInput } from '../components/ui/Input';
import { Button } from '../components/ui/Button';
import { VerdictBadge } from '../components/ui/Badge';
import { RiskScoreGauge } from '../components/common/RiskScoreGauge';
import { useToast } from '../context/ToastContext';
import { useNavigation } from '../context/NavigationContext';
import { api } from '../services/api';
import type { ScreenshotAnalysisResult } from '../types';
import {
  Image as ImageIcon,
  Shield,
  Search,
  CheckCircle2,
  AlertTriangle,
  MessageSquare,
  Sparkles,
  RotateCcw,
  Globe,
  ShieldAlert,
  Download,
  FileText,
  Lock,
  Layers,
  Upload,
  X,
  Eye,
  Crosshair,
  Copy,
  Info,
} from 'lucide-react';

interface ScreenshotDemoPreset {
  label: string;
  badge: string;
  badgeColor: string;
  suspectedBrand: string;
  sourceUrl: string;
  headline: string;
  bodyText: string;
  primaryButtonText: string;
  securityFooter: string;
}

const DEMO_PRESETS: ScreenshotDemoPreset[] = [
  {
    label: 'PayPal Spoofed Login Modal',
    badge: 'HIGH RISK',
    badgeColor: 'text-rose-400 bg-rose-950/60 border-rose-800/60',
    suspectedBrand: 'PayPal',
    sourceUrl: 'http://194.28.11.22/paypal/verify-identity',
    headline: 'PayPal - Confirm Your Identity & Restore Access',
    bodyText: 'Security Notice: Unusual activity detected from an unrecognized IP location.\n\nPlease enter your PayPal email address, account password, and one-time verification code immediately to prevent permanent account suspension.\n\nSimulated Address: http://194.28.11.22/paypal-login/auth-gate.xyz',
    primaryButtonText: 'Verify Password & Security Code',
    securityFooter: 'Secured by Norton Antivirus 2026 | Verified by TrustE',
  },
  {
    label: 'Microsoft 365 Credential Challenge',
    badge: 'HIGH RISK',
    badgeColor: 'text-rose-400 bg-rose-950/60 border-rose-800/60',
    suspectedBrand: 'Microsoft 365',
    sourceUrl: 'https://login.microsoft.auth-portal-gate.xyz/session',
    headline: 'Microsoft 365 - Mandatory Password Expiration Alert',
    bodyText: 'Your corporate Microsoft 365 session has expired. Action required within 2 hours to avoid mailbox lockout.\n\nEnter your corporate password and two-factor authenticator code to synchronize your Outlook mailbox.\n\nDestination: http://login-microsoft365.auth-token.xyz',
    primaryButtonText: 'Sign In to Corporate Account',
    securityFooter: 'Microsoft Cloud Identity Platform (Unauthorized access prohibited)',
  },
  {
    label: 'State Bank of India (SBI) Phishing Lure',
    badge: 'HIGH RISK',
    badgeColor: 'text-rose-400 bg-rose-950/60 border-rose-800/60',
    suspectedBrand: 'State Bank of India (SBI)',
    sourceUrl: 'http://onlinesbi.co.in.auth-portal-gate.xyz/login',
    headline: 'State Bank of India - Mandatory KYC Update',
    bodyText: 'Dear SBI Customer, your OnlineSBI net banking profile will be blocked within 24 hours due to pending KYC verification.\n\nPlease enter your User ID, Net Banking Password, and Profile Password immediately to verify your identity.\n\nSimulated Portal: http://onlinesbi.co.in.auth-portal-gate.xyz/sbi-verify',
    primaryButtonText: 'Verify Net Banking Credentials',
    securityFooter: 'State Bank of India Security Operations | Authorized Electronic Banking',
  },
  {
    label: 'Corporate Intranet Dashboard',
    badge: 'CLEAN / SAFE',
    badgeColor: 'text-emerald-400 bg-emerald-950/60 border-emerald-800/60',
    suspectedBrand: 'Auto-Detect',
    sourceUrl: 'https://intranet.corporate-defense.internal/dashboard',
    headline: 'Internal SOC Operations & Knowledge Base',
    bodyText: 'Welcome to the Corporate Security Portal. Review your weekly security awareness guides, project documentation, and employee directory on our internal intranet.',
    primaryButtonText: 'Open Employee Directory',
    securityFooter: 'Corporate Defense Internal Network | TLS 1.3 Encrypted',
  },
];

export const ScreenshotAnalyzerPage: React.FC = () => {
  const { showToast } = useToast();
  const { navigateToAssistantWithAnalysis } = useNavigation();
  const fileInputRef = useRef<HTMLInputElement>(null);

  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [imagePreviewUrl, setImagePreviewUrl] = useState<string | null>(null);
  const [suspectedBrand, setSuspectedBrand] = useState('Auto-Detect');
  const [sourceUrl, setSourceUrl] = useState('');
  const [isDragging, setIsDragging] = useState(false);

  const [isScanning, setIsScanning] = useState(false);
  const [result, setResult] = useState<ScreenshotAnalysisResult | null>(null);

  // Helper to generate a realistic canvas screenshot from preset text
  const generatePresetImageFile = async (preset: ScreenshotDemoPreset): Promise<File> => {
    const canvas = document.createElement('canvas');
    canvas.width = 900;
    canvas.height = 540;
    const ctx = canvas.getContext('2d');
    if (!ctx) throw new Error('Canvas not supported');

    // Background
    ctx.fillStyle = '#0a0f1d';
    ctx.fillRect(0, 0, canvas.width, canvas.height);

    // Browser header bar simulation
    ctx.fillStyle = '#1e293b';
    ctx.fillRect(0, 0, canvas.width, 48);

    // Simulated browser dots
    ctx.fillStyle = '#ef4444';
    ctx.beginPath();
    ctx.arc(24, 24, 6, 0, Math.PI * 2);
    ctx.fill();
    ctx.fillStyle = '#f59e0b';
    ctx.beginPath();
    ctx.arc(42, 24, 6, 0, Math.PI * 2);
    ctx.fill();
    ctx.fillStyle = '#10b981';
    ctx.beginPath();
    ctx.arc(60, 24, 6, 0, Math.PI * 2);
    ctx.fill();

    // Simulated address bar
    ctx.fillStyle = '#0f172a';
    ctx.roundRect(90, 10, canvas.width - 120, 28, 6);
    ctx.fill();
    ctx.fillStyle = preset.sourceUrl.startsWith('https://') ? '#38bdf8' : '#f87171';
    ctx.font = '13px monospace';
    ctx.fillText(preset.sourceUrl || 'https://internal-portal.internal', 104, 29);

    // Modal card canvas
    ctx.fillStyle = '#111827';
    ctx.strokeStyle = '#334155';
    ctx.lineWidth = 1.5;
    ctx.roundRect(70, 75, canvas.width - 140, canvas.height - 105, 12);
    ctx.fill();
    ctx.stroke();

    // Brand Header banner
    ctx.fillStyle = '#38bdf8';
    ctx.font = 'bold 22px sans-serif';
    ctx.fillText(preset.headline, 100, 125);

    // Body Text
    ctx.fillStyle = '#cbd5e1';
    ctx.font = '15px sans-serif';
    const lines = preset.bodyText.split('\n');
    let y = 175;
    lines.forEach((line) => {
      ctx.fillText(line, 100, y);
      y += 28;
    });

    // Simulated button
    ctx.fillStyle = '#0284c7';
    ctx.roundRect(100, y + 20, 320, 44, 8);
    ctx.fill();
    ctx.fillStyle = '#ffffff';
    ctx.font = 'bold 15px sans-serif';
    ctx.fillText(preset.primaryButtonText, 130, y + 48);

    // Security Footer
    ctx.fillStyle = '#64748b';
    ctx.font = '12px monospace';
    ctx.fillText(preset.securityFooter, 100, canvas.height - 50);

    return new Promise((resolve) => {
      canvas.toBlob((blob) => {
        const file = new File([blob!], `${preset.label.toLowerCase().replace(/[^a-z0-9]/g, '_')}.png`, {
          type: 'image/png',
        });
        resolve(file);
      }, 'image/png');
    });
  };

  const handleApplyPreset = async (preset: ScreenshotDemoPreset) => {
    setSuspectedBrand(preset.suspectedBrand);
    setSourceUrl(preset.sourceUrl);
    setResult(null);

    try {
      const generatedFile = await generatePresetImageFile(preset);
      setSelectedFile(generatedFile);
      const preview = URL.createObjectURL(generatedFile);
      setImagePreviewUrl(preview);
      showToast({
        title: 'Demo Scenario Loaded',
        message: `Generated realistic capture: ${preset.label}`,
        type: 'info',
      });
    } catch (err) {
      console.error('Failed to generate preset image:', err);
    }
  };

  const handleFileSelect = (file: File) => {
    // Validate file size (< 10 MB)
    if (file.size > 10 * 1024 * 1024) {
      showToast({
        title: 'File Too Large',
        message: `File size (${(file.size / (1024 * 1024)).toFixed(1)} MB) exceeds 10 MB limit.`,
        type: 'error',
      });
      return;
    }

    // Validate extension
    const validExtensions = ['.png', '.jpg', '.jpeg', '.webp'];
    const hasValidExt = validExtensions.some((ext) => file.name.toLowerCase().endsWith(ext));
    if (!hasValidExt) {
      showToast({
        title: 'Unsupported Format',
        message: 'Please upload a PNG, JPEG, or WEBP image file.',
        type: 'warning',
      });
      return;
    }

    setSelectedFile(file);
    const preview = URL.createObjectURL(file);
    setImagePreviewUrl(preview);
    setResult(null);
    showToast({
      title: 'Image Loaded',
      message: `Selected: ${file.name} (${(file.size / 1024).toFixed(1)} KB)`,
      type: 'success',
    });
  };

  const handleDragOver = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(true);
  };

  const handleDragLeave = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(false);
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(false);
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      handleFileSelect(e.dataTransfer.files[0]);
    }
  };

  const handleReset = () => {
    setSelectedFile(null);
    if (imagePreviewUrl) {
      URL.revokeObjectURL(imagePreviewUrl);
      setImagePreviewUrl(null);
    }
    setSuspectedBrand('Auto-Detect');
    setSourceUrl('');
    setResult(null);
    showToast({ title: 'Workspace Reset', message: 'All inputs and image previews cleared.', type: 'info' });
  };

  const handleRunScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedFile) {
      showToast({
        title: 'No Image Provided',
        message: 'Please choose or drag-and-drop a screenshot image first.',
        type: 'warning',
      });
      return;
    }

    setIsScanning(true);
    setResult(null);

    const formData = new FormData();
    formData.append('file', selectedFile);
    if (suspectedBrand && suspectedBrand !== 'Auto-Detect') {
      formData.append('suspected_brand', suspectedBrand);
    }
    if (sourceUrl.trim()) {
      formData.append('source_url', sourceUrl.trim());
    }

    try {
      const response = await api.analyzeScreenshot(formData);
      setResult(response);

      if (response.risk_level === 'High') {
        showToast({
          title: 'Threat Detected',
          message: `High-risk ${response.threat_category} identified (${response.risk_score}/100).`,
          type: 'error',
        });
      } else if (response.risk_level === 'Medium') {
        showToast({
          title: 'Suspicious Capture',
          message: `Elevated visual risk signals detected (${response.risk_score}/100).`,
          type: 'warning',
        });
      } else {
        showToast({
          title: 'Visual Triage Complete',
          message: 'Screenshot exhibits standard benign visual layout characteristics.',
          type: 'success',
        });
      }
    } catch (err: any) {
      console.error('Screenshot scan failed:', err);
      showToast({
        title: 'Analysis Failed',
        message: err.message || 'Optical inspection encountered an error.',
        type: 'error',
      });
    } finally {
      setIsScanning(false);
    }
  };

  const handleCopyOcrText = () => {
    if (!result?.extracted_text?.raw_text) return;
    navigator.clipboard.writeText(result.extracted_text.raw_text);
    showToast({ title: 'Copied', message: 'Extracted OCR text copied to clipboard.', type: 'success' });
  };

  const handleExportJson = () => {
    if (!result) return;
    const jsonStr = JSON.stringify(result, null, 2);
    const blob = new Blob([jsonStr], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `PhishGuard_Screenshot_Analysis_${result.id}_${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
    showToast({ title: 'Export Complete', message: 'Dossier downloaded as JSON.', type: 'success' });
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-3 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-purple-500/10 border border-purple-500/30 flex items-center justify-center text-purple-400">
              <ImageIcon className="w-4 h-4" />
            </div>
            <h1 className="text-2xl font-extrabold text-slate-100 tracking-tight">
              Optical Screenshot Phishing Analyzer
            </h1>
          </div>
          <p className="text-xs sm:text-sm text-slate-400 mt-1">
            Native Windows OCR character extraction, deceptive branding detection, and visual address-bar illusion heuristics.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <Button
            variant="ghost"
            size="sm"
            leftIcon={<RotateCcw className="w-3.5 h-3.5" />}
            onClick={handleReset}
          >
            Clear Workspace
          </Button>
        </div>
      </div>

      {/* Preset Demonstration Scenarios */}
      <Card
        title={
          <div className="flex items-center gap-2">
            <Sparkles className="w-4 h-4 text-purple-400" />
            <span>Demonstration Visual Scenarios</span>
          </div>
        }
        subtitle="One-click load synthetic spoofed portals, phishing modals, and benign baseline captures"
      >
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
          {DEMO_PRESETS.map((demo, idx) => (
            <button
              key={idx}
              type="button"
              onClick={() => handleApplyPreset(demo)}
              className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80 hover:border-purple-500/50 hover:bg-slate-900/60 transition-all text-left group flex flex-col justify-between"
            >
              <div>
                <span className={`inline-block px-2 py-0.5 rounded text-[10px] font-bold border mb-2 ${demo.badgeColor}`}>
                  {demo.badge}
                </span>
                <h4 className="text-xs font-semibold text-slate-200 group-hover:text-purple-300 transition-colors">
                  {demo.label}
                </h4>
              </div>
              <span className="text-[10px] text-slate-500 font-mono mt-2 flex items-center gap-1">
                Load Capture &rarr;
              </span>
            </button>
          ))}
        </div>
      </Card>

      {/* Main Analysis Workspace */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Input & Upload Column */}
        <div className="lg:col-span-6 space-y-4">
          <Card
            title="Image Capture & Optical Configuration"
            subtitle="Upload a suspicious browser screenshot, modal capture, or notification"
          >
            <form onSubmit={handleRunScan} className="space-y-4">
              {/* Dropzone Area */}
              <div
                onDragOver={handleDragOver}
                onDragLeave={handleDragLeave}
                onDrop={handleDrop}
                onClick={() => fileInputRef.current?.click()}
                className={`p-5 rounded-xl border-2 border-dashed cursor-pointer transition-all flex flex-col items-center justify-center text-center ${
                  isDragging
                    ? 'border-purple-400 bg-purple-950/20'
                    : 'border-slate-800 bg-slate-950/50 hover:border-purple-500/40 hover:bg-slate-900/40'
                }`}
              >
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".png,.jpg,.jpeg,.webp"
                  className="hidden"
                  onChange={(e) => {
                    if (e.target.files && e.target.files[0]) {
                      handleFileSelect(e.target.files[0]);
                    }
                  }}
                />
                <div className="w-10 h-10 rounded-xl bg-purple-500/10 border border-purple-500/20 flex items-center justify-center text-purple-400 mb-2.5">
                  <Upload className="w-5 h-5" />
                </div>
                <p className="text-xs font-semibold text-slate-200">
                  Drag & drop screenshot image or <span className="text-purple-400 underline">browse</span>
                </p>
                <p className="text-[11px] text-slate-500 mt-1">
                  Supports PNG, JPEG, WEBP format up to 10 MB
                </p>
              </div>

              {/* Image Preview Card */}
              {imagePreviewUrl && selectedFile && (
                <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 space-y-2 animate-in fade-in">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-mono font-medium text-slate-300 truncate">
                      {selectedFile.name} ({(selectedFile.size / 1024).toFixed(1)} KB)
                    </span>
                    <button
                      type="button"
                      onClick={() => {
                        setSelectedFile(null);
                        setImagePreviewUrl(null);
                      }}
                      className="text-slate-500 hover:text-rose-400 transition-colors"
                    >
                      <X className="w-4 h-4" />
                    </button>
                  </div>
                  <div className="relative rounded-lg overflow-hidden border border-slate-800 max-h-60 bg-slate-900 flex items-center justify-center">
                    <img
                      src={imagePreviewUrl}
                      alt="Uploaded capture preview"
                      className="max-h-60 w-auto object-contain"
                    />
                  </div>
                </div>
              )}

              {/* Optional Parameters */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">
                    Suspected Target Brand
                  </label>
                  <select
                    value={suspectedBrand}
                    onChange={(e) => setSuspectedBrand(e.target.value)}
                    className="w-full bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200 font-mono focus:outline-none focus:border-purple-500"
                  >
                    <option value="Auto-Detect">Auto-Detect Brand</option>
                    <option value="State Bank of India (SBI)">State Bank of India (SBI)</option>
                    <option value="PayPal">PayPal</option>
                    <option value="Microsoft 365">Microsoft 365</option>
                    <option value="Google">Google Workspace</option>
                    <option value="Apple">Apple iCloud</option>
                    <option value="Bank of America">Bank of America</option>
                    <option value="Chase">Chase Bank</option>
                    <option value="MetaMask">MetaMask Vault</option>
                  </select>
                </div>

                <TextInput
                  label="Observed Destination URL (Optional)"
                  value={sourceUrl}
                  onChange={(e) => setSourceUrl(e.target.value)}
                  placeholder="e.g. http://194.28.11.22/login"
                  helperText="Checked offline for domain mismatch signals"
                />
              </div>

              {/* Defensive Inspection Principles Badge */}
              <div className="p-3 rounded-xl bg-slate-950/80 border border-slate-800/80 text-xs text-slate-400 space-y-1.5">
                <div className="flex items-center justify-between">
                  <span className="flex items-center gap-1.5">
                    <Lock className="w-3.5 h-3.5 text-purple-400" /> Windows Native OCR (0 MB Model Download)
                  </span>
                  <span className="text-purple-400 font-mono text-[10px]">LOCAL AIR-GAP</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="flex items-center gap-1.5">
                    <Shield className="w-3.5 h-3.5 text-cyan-400" /> False-Positive Suppression
                  </span>
                  <span className="text-cyan-400 font-mono text-[10px]">ACTIVE</span>
                </div>
              </div>

              <div className="pt-1">
                <Button
                  type="submit"
                  variant="cyber"
                  size="lg"
                  className="w-full"
                  isLoading={isScanning}
                  disabled={!selectedFile}
                  leftIcon={<Search className="w-4 h-4" />}
                >
                  {isScanning ? 'Extracting Optical Text & Signatures...' : 'Analyze Screenshot Threats'}
                </Button>
              </div>
            </form>
          </Card>
        </div>

        {/* Results Column */}
        <div className="lg:col-span-6 space-y-4">
          {isScanning ? (
            /* Animated Loading Scanner State */
            <Card className="h-full min-h-[500px] flex flex-col items-center justify-center text-center p-8 border-purple-500/30 bg-slate-950/90">
              <div className="relative w-20 h-20 mb-5">
                <div className="absolute inset-0 rounded-full border-2 border-purple-500/20 animate-ping" />
                <div className="absolute inset-2 rounded-full border-2 border-dashed border-purple-400 animate-spin" />
                <div className="absolute inset-0 flex items-center justify-center text-purple-400">
                  <Eye className="w-8 h-8" />
                </div>
              </div>
              <h3 className="text-base font-bold text-slate-100">
                Processing Optical Pixels & Text...
              </h3>
              <p className="text-xs text-slate-400 max-w-sm mt-1.5 leading-relaxed">
                Running native Windows OCR extraction, evaluating visible authentication gates, detecting deceptive address-bar canvas tricks, and scoring visual indicators.
              </p>
              <div className="mt-6 flex items-center gap-2 px-3 py-1.5 rounded-full bg-slate-900 border border-slate-800 text-[11px] font-mono text-purple-400">
                <Layers className="w-3.5 h-3.5 animate-pulse" />
                <span>Optical Character Recognition Active</span>
              </div>
            </Card>
          ) : result ? (
            /* Comprehensive Optical Threat Report */
            <div className="space-y-4 animate-in fade-in duration-300">
              {/* Score & Verdict Card */}
              <Card
                title={
                  <div className="flex items-center justify-between w-full">
                    <span className="flex items-center gap-2">
                      <ShieldAlert className="w-4 h-4 text-purple-400" />
                      <span>Optical Threat Assessment</span>
                    </span>
                    <VerdictBadge verdict={result.verdict} />
                  </div>
                }
                glow={result.risk_level === 'High' ? 'red' : result.risk_level === 'Medium' ? 'purple' : 'cyan'}
              >
                <div className="flex flex-col sm:flex-row items-center justify-around gap-6 py-2">
                  <RiskScoreGauge score={result.risk_score} riskLevel={result.risk_level} size={170} />

                  <div className="space-y-2.5 text-left flex-1 min-w-0">
                    <div>
                      <span className="text-[10px] uppercase font-mono text-slate-400 block">
                        Primary Threat Category
                      </span>
                      <span className="text-base font-bold text-slate-100 block truncate">
                        {result.threat_category}
                      </span>
                    </div>

                    <div>
                      <span className="text-[10px] uppercase font-mono text-slate-400 block">
                        Visual Confidence
                      </span>
                      <span className="text-xs font-semibold font-mono text-purple-300">
                        {result.confidence} Confidence (Converging Visual Evidence)
                      </span>
                    </div>

                    <div className="pt-2 border-t border-slate-800">
                      <p className="text-xs text-slate-300 leading-relaxed">
                        {result.detailed_verdict}
                      </p>
                    </div>
                  </div>
                </div>

                {/* Metadata Pill Row */}
                <div className="mt-3 pt-3 border-t border-slate-800/80 flex flex-wrap gap-2 text-[11px] font-mono text-slate-400">
                  <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-800">
                    Dimensions: {result.image_metadata.width}x{result.image_metadata.height}
                  </span>
                  <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-800">
                    Format: {result.image_metadata.format}
                  </span>
                  <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-800">
                    Size: {result.image_metadata.file_size_kb} KB
                  </span>
                  <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-800">
                    Ratio: {result.image_metadata.aspect_ratio}
                  </span>
                </div>
              </Card>

              {/* Brand Signature Analysis */}
              {result.brand_analysis && result.brand_analysis.detected_brand && (
                <Card
                  title={
                    <div className="flex items-center gap-2">
                      <Crosshair className="w-4 h-4 text-purple-400" />
                      <span>Brand Signature & Impersonation Inspection</span>
                    </div>
                  }
                  subtitle="Optical match against official corporate service signatures"
                >
                  <div className="space-y-2.5 text-xs">
                    <div className="p-3 rounded-lg bg-slate-950/60 border border-slate-800 grid grid-cols-2 gap-3">
                      <div>
                        <span className="text-[10px] uppercase font-mono text-slate-500 block">Observed Brand</span>
                        <span className="font-bold text-slate-100 block mt-0.5">
                          {result.brand_analysis.detected_brand}
                        </span>
                      </div>
                      <div>
                        <span className="text-[10px] uppercase font-mono text-slate-500 block">Impersonation Status</span>
                        <span
                          className={`inline-block font-mono font-bold mt-0.5 ${
                            result.brand_analysis.is_impersonation_suspected
                              ? 'text-rose-400'
                              : 'text-emerald-400'
                          }`}
                        >
                          {result.brand_analysis.is_impersonation_suspected
                            ? 'SUSPECTED MISMATCH'
                            : 'NO MISMATCH OBSERVED'}
                        </span>
                      </div>
                    </div>

                    {result.brand_analysis.target_domains.length > 0 && (
                      <div className="text-[11px] text-slate-400">
                        <span className="font-mono text-slate-500">Official Infrastructure Domains: </span>
                        <span className="font-mono text-cyan-300">
                          {result.brand_analysis.target_domains.join(', ')}
                        </span>
                      </div>
                    )}
                  </div>
                </Card>
              )}

              {/* Detected Visual Indicators */}
              <Card
                title={
                  <div className="flex items-center gap-2">
                    <AlertTriangle className="w-4 h-4 text-amber-400" />
                    <span>Visual Phishing Indicators ({result.visual_indicators.length})</span>
                  </div>
                }
                subtitle="Categorized visual evidence with optical confidence scores"
              >
                {result.visual_indicators.length === 0 ? (
                  <div className="p-3.5 rounded-lg bg-emerald-950/20 border border-emerald-900/30 text-xs text-emerald-300 flex items-center gap-2">
                    <CheckCircle2 className="w-4 h-4 text-emerald-400 flex-shrink-0" />
                    <span>No visual phishing indicators detected. The screenshot passed all optical layout checks.</span>
                  </div>
                ) : (
                  <div className="space-y-2">
                    {result.visual_indicators.map((ind, i) => (
                      <div
                        key={i}
                        className={`p-3 rounded-xl border text-xs leading-relaxed space-y-1.5 ${
                          ind.severity === 'HIGH'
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
                                ind.severity === 'HIGH'
                                  ? 'bg-rose-900/80 text-rose-300 border border-rose-700/60'
                                  : ind.severity === 'MEDIUM'
                                  ? 'bg-amber-900/80 text-amber-300 border border-amber-700/60'
                                  : 'bg-slate-800 text-slate-400 border border-slate-700'
                              }`}
                            >
                              {ind.severity}
                            </span>
                            <span className="text-[10px] font-mono text-slate-400 uppercase tracking-wider px-2 py-0.5 rounded bg-slate-900/90 border border-slate-800">
                              {ind.category}
                            </span>
                          </div>
                          <strong className="text-slate-100 font-semibold">{ind.name}</strong>
                        </div>

                        <p className="text-[11px] opacity-90 leading-relaxed">
                          {ind.explanation}
                        </p>

                        {ind.evidence && (
                          <div className="pt-1 flex items-center gap-1.5 text-[11px] font-mono text-purple-300 bg-slate-950/80 px-2 py-1 rounded border border-slate-800/80">
                            <span className="text-slate-500 font-bold uppercase text-[9px]">Evidence:</span>
                            <span className="truncate">{ind.evidence}</span>
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </Card>

              {/* Extracted OCR Text Card */}
              <Card
                title={
                  <div className="flex items-center justify-between w-full">
                    <span className="flex items-center gap-2">
                      <FileText className="w-4 h-4 text-cyan-400" />
                      <span>Extracted Optical Text ({result.extracted_text.word_count} words)</span>
                    </span>
                    <button
                      type="button"
                      onClick={handleCopyOcrText}
                      className="text-xs text-cyan-400 hover:text-cyan-300 flex items-center gap-1 font-mono"
                    >
                      <Copy className="w-3.5 h-3.5" /> Copy Text
                    </button>
                  </div>
                }
                subtitle={`Processed via ${result.extracted_text.ocr_engine_used}`}
              >
                <div className="p-3 rounded-lg bg-slate-950/90 border border-slate-800 max-h-40 overflow-y-auto">
                  <pre className="text-xs font-mono text-slate-300 whitespace-pre-wrap leading-relaxed">
                    {result.extracted_text.raw_text || '(No textual characters recognized in image)'}
                  </pre>
                </div>
              </Card>

              {/* Observed Hyperlinks Static Evaluation */}
              {result.observed_urls.length > 0 && (
                <Card
                  title={
                    <div className="flex items-center gap-2">
                      <Globe className="w-4 h-4 text-purple-400" />
                      <span>Visible Destination Hyperlinks ({result.observed_urls.length})</span>
                    </div>
                  }
                  subtitle="Offline static analysis: no external network requests were made"
                >
                  <div className="space-y-2">
                    {result.observed_urls.map((link, idx) => (
                      <div
                        key={idx}
                        className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80 space-y-1 text-xs"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-slate-200 truncate font-medium flex-1">
                            {link.url}
                          </span>
                          <span
                            className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold uppercase ${
                              link.risk_level === 'HIGH'
                                ? 'bg-rose-950 text-rose-300 border border-rose-800'
                                : link.risk_level === 'MEDIUM'
                                ? 'bg-amber-950 text-amber-300 border border-amber-800'
                                : 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                            }`}
                          >
                            {link.risk_level} STATIC RISK
                          </span>
                        </div>
                        <div className="flex flex-wrap gap-1 pt-1">
                          {link.flags.map((f, fi) => (
                            <span
                              key={fi}
                              className="text-[10px] px-2 py-0.5 rounded bg-slate-900 text-slate-400 border border-slate-800 font-mono"
                            >
                              {f}
                            </span>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                </Card>
              )}

              {/* Defensive Limitations Banner */}
              <div className="p-3.5 rounded-xl bg-slate-950 border border-cyan-900/40 text-xs text-slate-300 space-y-1.5">
                <span className="font-semibold text-cyan-400 flex items-center gap-1.5 uppercase font-mono text-[10px]">
                  <Info className="w-3.5 h-3.5" /> Defensive Scope & Limitations Notice
                </span>
                <ul className="space-y-1 text-slate-400 text-[11px] pl-4 list-disc">
                  {result.limitations.map((lim, idx) => (
                    <li key={idx}>{lim}</li>
                  ))}
                </ul>
              </div>

              {/* Recommended Actions */}
              <Card
                title={
                  <div className="flex items-center gap-2">
                    <CheckCircle2 className="w-4 h-4 text-purple-400" />
                    <span>Recommended Defensive Countermeasures</span>
                  </div>
                }
                subtitle="Mitigation steps tailored to optical threat classification"
              >
                <div className="space-y-1.5">
                  {result.recommendations.map((rec, i) => (
                    <div
                      key={i}
                      className="p-2.5 rounded-lg bg-slate-950/60 border border-slate-800/80 text-xs text-slate-200 leading-snug flex items-start gap-2"
                    >
                      <span>{rec}</span>
                    </div>
                  ))}
                </div>

                {/* Bottom Actions */}
                <div className="flex flex-col sm:flex-row items-center gap-2.5 pt-4 mt-3 border-t border-slate-800/80">
                  <Button
                    variant="cyber"
                    size="sm"
                    className="w-full sm:w-auto"
                    leftIcon={<MessageSquare className="w-3.5 h-3.5" />}
                    onClick={() =>
                      navigateToAssistantWithAnalysis({
                        id: result.id,
                        analysis_type: 'screenshot',
                        name: result.name,
                        input_summary: result.input_summary,
                        risk_score: result.risk_score,
                        risk_level: result.risk_level,
                        threat_category: result.threat_category,
                        verdict: result.verdict,
                        indicators: result.visual_indicators.map((i) => i.name),
                        recommendations: result.recommendations,
                        created_at: result.created_at,
                      })
                    }
                  >
                    Consult AI Assistant
                  </Button>

                  <Button
                    variant="secondary"
                    size="sm"
                    className="w-full sm:w-auto"
                    leftIcon={<Download className="w-3.5 h-3.5" />}
                    onClick={handleExportJson}
                  >
                    Export JSON Dossier
                  </Button>

                  <Button
                    variant="ghost"
                    size="sm"
                    className="w-full sm:w-auto sm:ml-auto"
                    onClick={handleReset}
                  >
                    Analyze Another Screenshot
                  </Button>
                </div>
              </Card>
            </div>
          ) : (
            /* Empty State Waiting for Capture */
            <Card className="h-full min-h-[500px] flex flex-col items-center justify-center text-center p-8 border-dashed border-slate-800">
              <div className="w-16 h-16 rounded-2xl bg-slate-900/80 border border-slate-800 flex items-center justify-center text-slate-500 mb-4">
                <Sparkles className="w-8 h-8 text-purple-400/50" />
              </div>
              <h3 className="text-base font-semibold text-slate-200">
                Awaiting Optical Screenshot Capture
              </h3>
              <p className="text-xs text-slate-400 max-w-xs mt-1.5 leading-relaxed">
                Choose a demonstration scenario above or upload an image capture to inspect optical text, credential prompts, and brand impersonation.
              </p>
              <div className="mt-6 flex flex-wrap justify-center gap-2 text-[11px] text-slate-500">
                <span className="px-2.5 py-1 rounded-md bg-slate-900 border border-slate-800 flex items-center gap-1">
                  <Shield className="w-3 h-3 text-purple-400" /> False-Positive Guard
                </span>
                <span className="px-2.5 py-1 rounded-md bg-slate-900 border border-slate-800 flex items-center gap-1">
                  <Eye className="w-3 h-3 text-cyan-400" /> Windows Native OCR
                </span>
              </div>
            </Card>
          )}
        </div>
      </div>
    </div>
  );
};
