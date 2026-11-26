import React, { useState, useRef } from 'react';
import { Card } from '../components/ui/Card';
import { TextInput, TextArea } from '../components/ui/Input';
import { Button } from '../components/ui/Button';
import { VerdictBadge } from '../components/ui/Badge';
import { RiskScoreGauge } from '../components/common/RiskScoreGauge';
import { useToast } from '../context/ToastContext';
import { useNavigation } from '../context/NavigationContext';
import { api } from '../services/api';
import type { EmailAnalysisResult } from '../types';
import {
  Mail,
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
  Terminal,
  FileText,
  Lock,
  Layers,
  Upload,
  Paperclip,
  X,
  FileCode,
  Key,
  Check,
  AlertCircle,
  Plus,
} from 'lucide-react';

interface DemoPreset {
  label: string;
  badge: string;
  badgeColor: string;
  subject: string;
  sender: string;
  body: string;
  attachments?: string[];
  rawHeaders?: string;
}

const DEMO_PRESETS: DemoPreset[] = [
  {
    label: 'Microsoft 365 Password Phish',
    badge: 'HIGH RISK',
    badgeColor: 'text-rose-400 bg-rose-950/60 border-rose-800/60',
    subject: 'Urgent: Microsoft 365 Password Expiration & Mandatory Verification',
    sender: 'IT-Helpdesk <alert@security-office-login.xyz>',
    body: `Dear Employee,\n\nYour Microsoft 365 corporate password expires in 2 hours. To avoid permanent service suspension and lost email synchronization, you are required to verify your login credentials immediately.\n\nClick here to confirm your credentials: http://194.28.11.22/verify-login or https://login.microsoft.auth-gate.xyz/account\n\nFailure to complete verification within 24 hours will result in account lockout.\n\nGlobal IT Security Administration`,
    attachments: [],
    rawHeaders: `From: IT-Helpdesk <alert@security-office-login.xyz>\nSubject: Urgent: Microsoft 365 Password Expiration & Mandatory Verification\nReply-To: collector@darknet-inbox.xyz\nAuthentication-Results: spf=fail (sender IP 194.28.11.22)\nReceived-SPF: fail`,
  },
  {
    label: 'PayPal Brand Impersonation',
    badge: 'HIGH RISK',
    badgeColor: 'text-rose-400 bg-rose-950/60 border-rose-800/60',
    subject: 'Security Alert: Your PayPal Account Has Been Temporarily Restricted',
    sender: 'PayPal Fraud Protection <support@service-paypal-verify.click>',
    body: `Notice of Account Limitation:\n\nWe detected unauthorized access to your account from an unrecognized location. To restore your account features, please verify your identity and enter your one-time authentication code.\n\nVerify Identity: https://paypal-security-auth-check.click/restore-access\n\nIf you do not respond within 48 hours, all transactions will be permanently disabled.\n\nPayPal Security Team`,
    attachments: [],
  },
  {
    label: 'Weaponized Invoice (.pdf.exe)',
    badge: 'MALWARE VECTOR',
    badgeColor: 'text-rose-400 bg-rose-950/60 border-rose-800/60',
    subject: 'OVERDUE: Final Warning - Invoice #INV-88902 Settlement Required',
    sender: 'Accounts Payable <billing@apex-vendor-holdings.top>',
    body: `Attention Accounts Payable,\n\nYour organization has an overdue balance of $14,850.00 regarding Invoice #INV-88902. Please review the attached invoice document Remittance_Statement_88902.pdf.exe and remit payment via international wire transfer today to avoid legal penalties.\n\nPayment Portal: http://billing-portal-invoicing.net/download-statement\n\nAccounts Receivable Team`,
    attachments: ['Remittance_Statement_88902.pdf.exe'],
    rawHeaders: `From: Accounts Payable <billing@apex-vendor-holdings.top>\nSubject: OVERDUE: Final Warning - Invoice #INV-88902 Settlement Required\nReply-To: shadow-collect@scam-destination.top`,
  },
  {
    label: 'Legitimate Corporate HR Notice',
    badge: 'CLEAN / SAFE',
    badgeColor: 'text-emerald-400 bg-emerald-950/60 border-emerald-800/60',
    subject: 'Annual Benefits Enrollment Period — Employee Guide & FAQ',
    sender: 'Corporate HR <hr-benefits@corporate-defense.internal>',
    body: `Hello Team,\n\nThis is a friendly reminder that the annual open enrollment period for health and dental benefits begins on November 1st. Please review the attached benefits summary document and visit our internal corporate intranet portal for plan comparisons.\n\nIntranet Portal: https://intranet.corporate-defense.internal/benefits\n\nPlease reach out to our team during office hours if you have any questions.\n\nBest regards,\nHuman Resources Operations`,
    attachments: ['Benefits_Summary_2026.pdf'],
    rawHeaders: `From: Corporate HR <hr-benefits@corporate-defense.internal>\nSubject: Annual Benefits Enrollment Period — Employee Guide & FAQ\nAuthentication-Results: spf=pass; dkim=pass`,
  },
];

export const EmailAnalyzerPage: React.FC = () => {
  const { showToast } = useToast();
  const { navigateToAssistantWithAnalysis } = useNavigation();
  const fileInputRef = useRef<HTMLInputElement>(null);

  const [subject, setSubject] = useState(DEMO_PRESETS[0].subject);
  const [sender, setSender] = useState(DEMO_PRESETS[0].sender);
  const [body, setBody] = useState(DEMO_PRESETS[0].body);
  const [attachments, setAttachments] = useState<string[]>(DEMO_PRESETS[0].attachments || []);
  const [newAttachmentInput, setNewAttachmentInput] = useState('');

  const [showRawParser, setShowRawParser] = useState(false);
  const [rawPastedEmail, setRawPastedEmail] = useState(DEMO_PRESETS[0].rawHeaders || '');
  const [isDragging, setIsDragging] = useState(false);

  const [isScanning, setIsScanning] = useState(false);
  const [result, setResult] = useState<EmailAnalysisResult | null>(null);

  const handleApplyPreset = (preset: DemoPreset) => {
    setSubject(preset.subject);
    setSender(preset.sender);
    setBody(preset.body);
    setAttachments(preset.attachments ? [...preset.attachments] : []);
    setRawPastedEmail(preset.rawHeaders || '');
    setResult(null);
    showToast({
      title: 'Demo Scenario Loaded',
      message: `Loaded: ${preset.label}`,
      type: 'info',
    });
  };

  const parseEmailContent = (content: string, filename?: string) => {
    if (!content.trim()) {
      showToast({ title: 'Input Empty', message: 'No content found to parse.', type: 'warning' });
      return;
    }

    let parsedSubject = '';
    let parsedSender = '';
    let parsedBody = content;
    const extractedAttachments: string[] = [];

    // Extract Subject:
    const subjMatch = content.match(/^Subject:\s*(.*)$/im);
    if (subjMatch) {
      parsedSubject = subjMatch[1].trim();
    }

    // Extract From:
    const fromMatch = content.match(/^From:\s*(.*)$/im);
    if (fromMatch) {
      parsedSender = fromMatch[1].trim();
    }

    // Extract Body:
    const splitHeaders = content.split(/\r?\n\r?\n/);
    if (splitHeaders.length > 1 && (subjMatch || fromMatch)) {
      parsedBody = splitHeaders.slice(1).join('\n\n').trim();
    }

    // Extract potential attachment filenames from headers or MIME parts
    const attachmentMatches = content.matchAll(/(?:filename|name)=["']?([^"';\r\n]+)["']?/gi);
    for (const match of attachmentMatches) {
      const fn = match[1].trim();
      if (fn && !extractedAttachments.includes(fn)) {
        extractedAttachments.push(fn);
      }
    }

    if (parsedSubject) setSubject(parsedSubject);
    if (parsedSender) setSender(parsedSender);
    if (parsedBody) setBody(parsedBody);
    if (extractedAttachments.length > 0) {
      setAttachments((prev) => Array.from(new Set([...prev, ...extractedAttachments])));
    }
    setRawPastedEmail(content);
    setResult(null);

    showToast({
      title: 'Email Parsed Successfully',
      message: `Parsed ${filename || 'email input'}: ${parsedSubject ? `"${parsedSubject}"` : 'headers parsed'}.`,
      type: 'success',
    });
  };

  const handleFileUpload = (file: File) => {
    const reader = new FileReader();
    reader.onload = (e) => {
      const text = e.target?.result as string;
      if (text) {
        parseEmailContent(text, file.name);
      }
    };
    reader.readAsText(file);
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
      handleFileUpload(e.dataTransfer.files[0]);
    }
  };

  const handleFileInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files.length > 0) {
      handleFileUpload(e.target.files[0]);
    }
  };

  const handleAddAttachment = () => {
    if (!newAttachmentInput.trim()) return;
    const cleanFn = newAttachmentInput.trim();
    if (!attachments.includes(cleanFn)) {
      setAttachments([...attachments, cleanFn]);
    }
    setNewAttachmentInput('');
  };

  const handleRemoveAttachment = (fnToRemove: string) => {
    setAttachments(attachments.filter((fn) => fn !== fnToRemove));
  };

  const handleReset = () => {
    setSubject('');
    setSender('');
    setBody('');
    setRawPastedEmail('');
    setAttachments([]);
    setNewAttachmentInput('');
    setResult(null);
    showToast({ title: 'Reset Form', message: 'All inputs cleared.', type: 'info' });
  };

  const handleRunScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!sender.trim() || !subject.trim() || !body.trim()) {
      showToast({
        title: 'Missing Required Fields',
        message: 'Please provide Subject, Sender address, and Email content.',
        type: 'warning',
      });
      return;
    }

    setIsScanning(true);
    setResult(null);

    try {
      const response = await api.analyzeEmail({
        subject,
        sender,
        body,
        full_raw_email: rawPastedEmail.trim() || undefined,
        attachments: attachments.length > 0 ? attachments : undefined,
      });
      setResult(response);

      if (response.risk_level === 'High') {
        showToast({
          title: 'Threat Detected',
          message: `High-risk ${response.threat_category} identified (${response.risk_score}/100).`,
          type: 'error',
        });
      } else if (response.risk_level === 'Medium') {
        showToast({
          title: 'Suspicious Email',
          message: `Elevated risk signals detected (${response.risk_score}/100).`,
          type: 'warning',
        });
      } else {
        showToast({
          title: 'Analysis Complete',
          message: 'Email exhibits standard legitimate communication traits.',
          type: 'success',
        });
      }
    } catch (err: any) {
      console.error('Email analysis failed:', err);
      showToast({
        title: 'Analysis Error',
        message: err.message || 'Failed to process email analysis.',
        type: 'error',
      });
    } finally {
      setIsScanning(false);
    }
  };

  const handleExportJson = () => {
    if (!result) return;
    const jsonStr = JSON.stringify(result, null, 2);
    const blob = new Blob([jsonStr], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `PhishGuard_Email_Analysis_${result.id}_${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
    showToast({ title: 'Export Complete', message: 'Analysis downloaded as JSON.', type: 'success' });
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-3 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
              <Mail className="w-4 h-4" />
            </div>
            <h1 className="text-2xl font-extrabold text-slate-100 tracking-tight">
              Advanced Email Phishing Analyzer
            </h1>
          </div>
          <p className="text-xs sm:text-sm text-slate-400 mt-1">
            Defensive heuristics across urgency language, credential prompts, social engineering, sender traits, static URLs, and attachment risks.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <Button
            variant="ghost"
            size="sm"
            leftIcon={<RotateCcw className="w-3.5 h-3.5" />}
            onClick={handleReset}
          >
            Clear Form
          </Button>
        </div>
      </div>

      {/* Preset Demo Scenarios */}
      <Card
        title={
          <div className="flex items-center gap-2">
            <Sparkles className="w-4 h-4 text-cyan-400" />
            <span>Demonstration Threat Scenarios</span>
          </div>
        }
        subtitle="Quickly load real-world threat vectors, weaponized attachments, or legitimate baseline samples"
      >
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
          {DEMO_PRESETS.map((demo, idx) => (
            <button
              key={idx}
              type="button"
              onClick={() => handleApplyPreset(demo)}
              className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80 hover:border-cyan-500/50 hover:bg-slate-900/60 transition-all text-left group flex flex-col justify-between"
            >
              <div>
                <span
                  className={`inline-block px-2 py-0.5 rounded text-[10px] font-bold border mb-2 ${demo.badgeColor}`}
                >
                  {demo.badge}
                </span>
                <h4 className="text-xs font-semibold text-slate-200 group-hover:text-cyan-300 transition-colors">
                  {demo.label}
                </h4>
              </div>
              <span className="text-[10px] text-slate-500 font-mono mt-2 flex items-center gap-1">
                Load Scenario &rarr;
              </span>
            </button>
          ))}
        </div>
      </Card>

      {/* Main Analysis Workspace */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Form Column */}
        <div className="lg:col-span-6 space-y-4">
          <Card
            title="Email Content & Heuristic Parameters"
            subtitle="Upload an .eml file or provide sender, subject, body, and attachment metadata"
            headerAction={
              <button
                type="button"
                onClick={() => setShowRawParser(!showRawParser)}
                className="text-xs text-cyan-400 hover:text-cyan-300 flex items-center gap-1 font-mono"
              >
                <Terminal className="w-3.5 h-3.5" />
                {showRawParser ? 'Hide Raw Input' : 'Paste Raw RFC822 / Headers'}
              </button>
            }
          >
            {/* File Dropzone / Upload Area */}
            <div
              onDragOver={handleDragOver}
              onDragLeave={handleDragLeave}
              onDrop={handleDrop}
              onClick={() => fileInputRef.current?.click()}
              className={`mb-4 p-4 rounded-xl border-2 border-dashed cursor-pointer transition-all flex flex-col items-center justify-center text-center ${
                isDragging
                  ? 'border-cyan-400 bg-cyan-950/20'
                  : 'border-slate-800 bg-slate-950/50 hover:border-cyan-500/40 hover:bg-slate-900/40'
              }`}
            >
              <input
                ref={fileInputRef}
                type="file"
                accept=".eml,.msg,.txt"
                className="hidden"
                onChange={handleFileInputChange}
              />
              <div className="w-9 h-9 rounded-lg bg-cyan-500/10 border border-cyan-500/20 flex items-center justify-center text-cyan-400 mb-2">
                <Upload className="w-4 h-4" />
              </div>
              <p className="text-xs font-semibold text-slate-200">
                Drop <span className="text-cyan-400">.eml</span> or raw email text file here, or <span className="text-cyan-400 underline">browse</span>
              </p>
              <p className="text-[11px] text-slate-500 mt-0.5">
                Automatically extracts Subject, Sender, Body, Reply-To, and Attachments
              </p>
            </div>

            {/* Optional Raw Email Parser */}
            {showRawParser && (
              <div className="mb-4 p-3.5 rounded-xl bg-slate-950 border border-cyan-500/30 space-y-2 animate-in fade-in">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-cyan-300 flex items-center gap-1.5">
                    <FileText className="w-3.5 h-3.5" /> Raw RFC822 Headers & Message Body
                  </span>
                  <Button variant="cyber" size="sm" onClick={() => parseEmailContent(rawPastedEmail)}>
                    Extract Fields
                  </Button>
                </div>
                <textarea
                  rows={4}
                  value={rawPastedEmail}
                  onChange={(e) => setRawPastedEmail(e.target.value)}
                  placeholder="Paste raw email headers (e.g., 'From: ... \nSubject: ... \nReply-To: ...\n\nBody...')"
                  className="w-full bg-slate-900 border border-slate-800 rounded-lg p-2.5 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
                />
              </div>
            )}

            <form onSubmit={handleRunScan} className="space-y-4">
              <TextInput
                label="Sender Address (From: Header)"
                value={sender}
                onChange={(e) => setSender(e.target.value)}
                placeholder="e.g. IT Helpdesk <alert@security-office-login.xyz>"
                helperText="Includes display name and domain to detect spoofing signals"
                required
              />

              <TextInput
                label="Email Subject Line"
                value={subject}
                onChange={(e) => setSubject(e.target.value)}
                placeholder="e.g. Urgent: Account Verification Required"
                required
              />

              <TextArea
                label="Email Message Content / Body"
                value={body}
                onChange={(e) => setBody(e.target.value)}
                placeholder="Paste plain text body or HTML source..."
                rows={6}
                helperText="Extracted links and urgency cues will be statically evaluated offline"
                required
              />

              {/* Declared / Extracted Attachments Input */}
              <div className="space-y-2">
                <label className="block text-xs font-medium text-slate-300">
                  Attachments for Static Evaluation
                </label>
                <div className="flex gap-2">
                  <div className="relative flex-1">
                    <input
                      type="text"
                      value={newAttachmentInput}
                      onChange={(e) => setNewAttachmentInput(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') {
                          e.preventDefault();
                          handleAddAttachment();
                        }
                      }}
                      placeholder="e.g. Statement_Q3.pdf.exe or Invoice_INV-88902.zip"
                      className="w-full bg-slate-900/90 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200 placeholder-slate-500 font-mono focus:outline-none focus:border-cyan-500"
                    />
                  </div>
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    onClick={handleAddAttachment}
                    leftIcon={<Plus className="w-3.5 h-3.5" />}
                  >
                    Add
                  </Button>
                </div>

                {attachments.length > 0 && (
                  <div className="flex flex-wrap gap-1.5 pt-1">
                    {attachments.map((fn, idx) => (
                      <span
                        key={idx}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-slate-900 border border-slate-800 text-xs font-mono text-cyan-300"
                      >
                        <Paperclip className="w-3 h-3 text-slate-400" />
                        <span>{fn}</span>
                        <button
                          type="button"
                          onClick={() => handleRemoveAttachment(fn)}
                          className="hover:text-rose-400 text-slate-500 ml-1 transition-colors"
                        >
                          <X className="w-3 h-3" />
                        </button>
                      </span>
                    ))}
                  </div>
                )}
              </div>

              {/* Defensive Inspection Principles Badge */}
              <div className="p-3 rounded-xl bg-slate-950/80 border border-slate-800/80 text-xs text-slate-400 space-y-1.5">
                <div className="flex items-center justify-between">
                  <span className="flex items-center gap-1.5">
                    <Lock className="w-3.5 h-3.5 text-emerald-400" /> Offline Static URL Analysis
                  </span>
                  <span className="text-emerald-400 font-mono text-[10px]">100% AIR-GAPPED</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="flex items-center gap-1.5">
                    <Shield className="w-3.5 h-3.5 text-cyan-400" /> False-Positive Protection
                  </span>
                  <span className="text-cyan-400 font-mono text-[10px]">ACTIVE</span>
                </div>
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
                  {isScanning ? 'Analyzing Threat Indicators...' : 'Analyze Email Threats'}
                </Button>
              </div>
            </form>
          </Card>
        </div>

        {/* Results Column */}
        <div className="lg:col-span-6 space-y-4">
          {isScanning ? (
            /* Animated Loading Scanner State */
            <Card className="h-full min-h-[500px] flex flex-col items-center justify-center text-center p-8 border-cyan-500/30 bg-slate-950/90">
              <div className="relative w-20 h-20 mb-5">
                <div className="absolute inset-0 rounded-full border-2 border-cyan-500/20 animate-ping" />
                <div className="absolute inset-2 rounded-full border-2 border-dashed border-cyan-400 animate-spin" />
                <div className="absolute inset-0 flex items-center justify-center text-cyan-400">
                  <Shield className="w-8 h-8" />
                </div>
              </div>
              <h3 className="text-base font-bold text-slate-100">
                Analyzing Threat Indicators...
              </h3>
              <p className="text-xs text-slate-400 max-w-sm mt-1.5 leading-relaxed">
                Evaluating urgency language, extracting embedded URLs, checking attachment safety, verifying SPF/DKIM headers, and running false-positive suppression filters.
              </p>
              <div className="mt-6 flex items-center gap-2 px-3 py-1.5 rounded-full bg-slate-900 border border-slate-800 text-[11px] font-mono text-cyan-400">
                <Layers className="w-3.5 h-3.5 animate-pulse" />
                <span>Multi-Factor Evidence Convergence Engine Active</span>
              </div>
            </Card>
          ) : result ? (
            /* Comprehensive Threat Report */
            <div className="space-y-4 animate-in fade-in duration-300">
              {/* Score & Verdict Card */}
              <Card
                title={
                  <div className="flex items-center justify-between w-full">
                    <span className="flex items-center gap-2">
                      <ShieldAlert className="w-4 h-4 text-cyan-400" />
                      <span>Defensive Threat Assessment</span>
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
                        Confidence Rating
                      </span>
                      <span className="text-xs font-semibold font-mono text-cyan-300">
                        {result.confidence} Confidence (Converging Evidence)
                      </span>
                    </div>

                    <div className="pt-2 border-t border-slate-800">
                      <p className="text-xs text-slate-300 leading-relaxed">
                        {result.detailed_verdict}
                      </p>
                    </div>
                  </div>
                </div>
              </Card>

              {/* Detected Indicators */}
              <Card
                title={
                  <div className="flex items-center gap-2">
                    <AlertTriangle className="w-4 h-4 text-amber-400" />
                    <span>Detected Indicators ({result.detected_indicators.length})</span>
                  </div>
                }
                subtitle="Weighted signals categorized by threat domain with concrete evidence"
              >
                {result.detected_indicators.length === 0 ? (
                  <div className="p-3.5 rounded-lg bg-emerald-950/20 border border-emerald-900/30 text-xs text-emerald-300 flex items-center gap-2">
                    <CheckCircle2 className="w-4 h-4 text-emerald-400 flex-shrink-0" />
                    <span>No threat indicators detected. The message passed all defensive heuristic rules.</span>
                  </div>
                ) : (
                  <div className="space-y-2">
                    {result.detected_indicators.map((ind, i) => (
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
                              {ind.category || 'General'}
                            </span>
                          </div>
                          <strong className="text-slate-100 font-semibold">{ind.name}</strong>
                        </div>

                        <p className="text-[11px] opacity-90 leading-relaxed">
                          {ind.explanation}
                        </p>

                        {ind.evidence && (
                          <div className="pt-1 flex items-center gap-1.5 text-[11px] font-mono text-cyan-300 bg-slate-950/80 px-2 py-1 rounded border border-slate-800/80">
                            <span className="text-slate-500 font-bold uppercase text-[9px]">Evidence:</span>
                            <span className="truncate">{ind.evidence}</span>
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </Card>

              {/* Header Security Analysis Card (if headers present) */}
              {result.header_analysis && result.header_analysis.has_headers && (
                <Card
                  title={
                    <div className="flex items-center gap-2">
                      <Key className="w-4 h-4 text-cyan-400" />
                      <span>Cryptographic Header Security</span>
                    </div>
                  }
                  subtitle="SPF, DKIM, and Reply-To routing verification"
                >
                  <div className="space-y-2.5 text-xs">
                    <div className="grid grid-cols-2 gap-3 p-3 rounded-lg bg-slate-950/60 border border-slate-800">
                      <div>
                        <span className="text-[10px] uppercase font-mono text-slate-500 block">SPF Authentication</span>
                        <div className="mt-1 flex items-center gap-1.5">
                          {result.header_analysis.spf_status === 'PASS' ? (
                            <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-emerald-950 text-emerald-300 border border-emerald-800 flex items-center gap-1">
                              <Check className="w-3 h-3" /> SPF PASS
                            </span>
                          ) : result.header_analysis.spf_status === 'FAIL' ? (
                            <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-rose-950 text-rose-300 border border-rose-800 flex items-center gap-1">
                              <AlertCircle className="w-3 h-3" /> SPF FAIL
                            </span>
                          ) : (
                            <span className="text-slate-400 font-mono text-[11px]">Not Specified</span>
                          )}
                        </div>
                      </div>

                      <div>
                        <span className="text-[10px] uppercase font-mono text-slate-500 block">DKIM Signature</span>
                        <div className="mt-1 flex items-center gap-1.5">
                          {result.header_analysis.dkim_status === 'PASS' ? (
                            <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-emerald-950 text-emerald-300 border border-emerald-800 flex items-center gap-1">
                              <Check className="w-3 h-3" /> DKIM PASS
                            </span>
                          ) : result.header_analysis.dkim_status === 'FAIL' ? (
                            <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-rose-950 text-rose-300 border border-rose-800 flex items-center gap-1">
                              <AlertCircle className="w-3 h-3" /> DKIM FAIL
                            </span>
                          ) : (
                            <span className="text-slate-400 font-mono text-[11px]">Not Specified</span>
                          )}
                        </div>
                      </div>
                    </div>

                    {result.header_analysis.reply_to && (
                      <div className="p-2.5 rounded-lg bg-slate-950/60 border border-slate-800 text-[11px]">
                        <span className="text-slate-400 block font-mono">Reply-To Header:</span>
                        <span className="font-mono text-slate-200 mt-0.5 block truncate">
                          {result.header_analysis.reply_to}
                        </span>
                      </div>
                    )}

                    {result.header_analysis.flags.length > 0 && (
                      <div className="space-y-1">
                        {result.header_analysis.flags.map((flag, idx) => (
                          <div
                            key={idx}
                            className="p-2 rounded-lg text-[11px] font-mono bg-amber-950/20 text-amber-300 border border-amber-900/30 flex items-center gap-2"
                          >
                            <span className="w-1.5 h-1.5 rounded-full bg-amber-400" />
                            <span>{flag}</span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </Card>
              )}

              {/* Extracted Attachments Evaluation Card */}
              {result.extracted_attachments && result.extracted_attachments.length > 0 && (
                <Card
                  title={
                    <div className="flex items-center gap-2">
                      <Paperclip className="w-4 h-4 text-rose-400" />
                      <span>Attachment Security Evaluation ({result.extracted_attachments.length})</span>
                    </div>
                  }
                  subtitle="Static extension inspection and double-extension evasion checks"
                >
                  <div className="space-y-2">
                    {result.extracted_attachments.map((att, idx) => (
                      <div
                        key={idx}
                        className={`p-3 rounded-xl border text-xs space-y-1.5 ${
                          att.is_dangerous || att.risk_level === 'HIGH'
                            ? 'bg-rose-950/25 border-rose-900/40 text-rose-200'
                            : att.risk_level === 'MEDIUM'
                            ? 'bg-amber-950/25 border-amber-900/40 text-amber-200'
                            : 'bg-slate-950/70 border-slate-800 text-slate-300'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono font-bold text-slate-100 truncate flex items-center gap-1.5">
                            <FileCode className="w-3.5 h-3.5 text-cyan-400" />
                            {att.filename}
                          </span>
                          <span
                            className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold uppercase ${
                              att.is_dangerous || att.risk_level === 'HIGH'
                                ? 'bg-rose-950 text-rose-300 border border-rose-800'
                                : att.risk_level === 'MEDIUM'
                                ? 'bg-amber-950 text-amber-300 border border-amber-800'
                                : 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                            }`}
                          >
                            {att.is_dangerous ? 'HIGH EXECUTION RISK' : `${att.risk_level} RISK`}
                          </span>
                        </div>

                        <div className="flex flex-wrap gap-1.5 pt-0.5">
                          {att.flags.map((f, fi) => (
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

              {/* Sender Analysis Card */}
              {result.sender_analysis && (
                <Card
                  title={
                    <div className="flex items-center gap-2">
                      <Mail className="w-4 h-4 text-purple-400" />
                      <span>Sender Structure Analysis</span>
                    </div>
                  }
                  subtitle="Domain syntax, display name impersonation, and disposable TLD checks"
                >
                  <div className="space-y-2.5 text-xs">
                    <div className="grid grid-cols-2 gap-3 p-3 rounded-lg bg-slate-950/60 border border-slate-800">
                      <div>
                        <span className="text-[10px] uppercase font-mono text-slate-500 block">Parsed Address</span>
                        <span className="font-mono text-slate-200 truncate block mt-0.5">
                          {result.sender_analysis.email}
                        </span>
                      </div>
                      <div>
                        <span className="text-[10px] uppercase font-mono text-slate-500 block">Sender Domain</span>
                        <span className="font-mono text-cyan-300 truncate block mt-0.5">
                          {result.sender_analysis.domain || 'N/A'}
                        </span>
                      </div>
                    </div>

                    {result.sender_analysis.flags.length > 0 && (
                      <div className="space-y-1">
                        {result.sender_analysis.flags.map((flag, idx) => (
                          <div
                            key={idx}
                            className={`p-2 rounded-lg text-[11px] font-mono flex items-center gap-2 ${
                              result.sender_analysis.is_suspicious
                                ? 'bg-amber-950/20 text-amber-300 border border-amber-900/30'
                                : 'bg-slate-900/70 text-slate-400 border border-slate-800'
                            }`}
                          >
                            <span className="w-1.5 h-1.5 rounded-full bg-current" />
                            <span>{flag}</span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </Card>
              )}

              {/* Extracted Links & Safe Static Evaluation */}
              <Card
                title={
                  <div className="flex items-center gap-2">
                    <Globe className="w-4 h-4 text-cyan-400" />
                    <span>Extracted Hyperlinks ({result.extracted_urls.length})</span>
                  </div>
                }
                subtitle="Offline static inspection: IP destinations, subdomains, and protocol checks"
              >
                {result.extracted_urls.length === 0 ? (
                  <p className="text-xs text-slate-500 py-2 italic">
                    No embedded hyperlinks detected in the message body.
                  </p>
                ) : (
                  <div className="space-y-2">
                    {result.extracted_urls.map((link, idx) => (
                      <div
                        key={idx}
                        className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80 space-y-1.5 text-xs"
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

                        <div className="flex flex-wrap gap-1.5 pt-1">
                          {link.flags.map((f, fi) => (
                            <span
                              key={fi}
                              className="text-[10px] px-2 py-0.5 rounded bg-slate-900 text-slate-400 border border-slate-800"
                            >
                              {f}
                            </span>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </Card>

              {/* Recommended Actions */}
              <Card
                title={
                  <div className="flex items-center gap-2">
                    <CheckCircle2 className="w-4 h-4 text-cyan-400" />
                    <span>Recommended Mitigation Steps</span>
                  </div>
                }
                subtitle="Dynamic defense actions tailored to this specific threat level"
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
                        analysis_type: 'email',
                        name: result.name,
                        input_summary: result.input_summary,
                        risk_score: result.risk_score,
                        risk_level: result.risk_level,
                        threat_category: result.threat_category,
                        verdict: result.verdict,
                        indicators: result.detected_indicators.map((i) => i.name),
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
                    Analyze Another Email
                  </Button>
                </div>
              </Card>
            </div>
          ) : (
            /* Empty State Waiting for Analysis */
            <Card className="h-full min-h-[500px] flex flex-col items-center justify-center text-center p-8 border-dashed border-slate-800">
              <div className="w-16 h-16 rounded-2xl bg-slate-900/80 border border-slate-800 flex items-center justify-center text-slate-500 mb-4">
                <Sparkles className="w-8 h-8 text-cyan-400/50" />
              </div>
              <h3 className="text-base font-semibold text-slate-200">
                Awaiting Email Telemetry
              </h3>
              <p className="text-xs text-slate-400 max-w-xs mt-1.5 leading-relaxed">
                Choose a demonstration scenario above, upload an .eml file, or input your own email parameters to inspect indicators, calculate risk, and generate a mitigation brief.
              </p>
              <div className="mt-6 flex flex-wrap justify-center gap-2 text-[11px] text-slate-500">
                <span className="px-2.5 py-1 rounded-md bg-slate-900 border border-slate-800 flex items-center gap-1">
                  <Shield className="w-3 h-3 text-cyan-400" /> False-Positive Guard
                </span>
                <span className="px-2.5 py-1 rounded-md bg-slate-900 border border-slate-800 flex items-center gap-1">
                  <Globe className="w-3 h-3 text-purple-400" /> Offline URL Inspection
                </span>
                <span className="px-2.5 py-1 rounded-md bg-slate-900 border border-slate-800 flex items-center gap-1">
                  <Paperclip className="w-3 h-3 text-rose-400" /> Attachment Analysis
                </span>
              </div>
            </Card>
          )}
        </div>
      </div>
    </div>
  );
};
