export type AnalysisType = 'email' | 'screenshot' | 'website' | 'file';
export type RiskLevel = 'Low' | 'Medium' | 'High';
export type Verdict = 'Malicious' | 'Suspicious' | 'Clean';

export interface AnalysisRecord {
  id: number;
  analysis_type: AnalysisType;
  name: string;
  input_summary?: string;
  risk_score: number; // 0-100
  risk_level: RiskLevel;
  threat_category: string;
  verdict: Verdict;
  indicators: string[];
  recommendations: string[];
  created_at: string;
}

export interface MetricCardData {
  title: string;
  value: string;
  numeric_value: number;
  change_pct: string;
  is_positive_trend: boolean;
  status_label: string;
}

export interface ThreatActivityPoint {
  date: string;
  total: number;
  threats: number;
  safe: number;
}

export interface CategoryDistribution {
  name: string;
  value: number;
  percentage: number;
  color: string;
}

export interface RiskDistribution {
  low: number;
  medium: number;
  high: number;
  low_pct: number;
  medium_pct: number;
  high_pct: number;
}

export interface SecurityAlertItem {
  id: string;
  title: string;
  category: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  timestamp: string;
  description: string;
}

export interface DashboardStats {
  metrics: Record<string, MetricCardData>;
  threat_activity: ThreatActivityPoint[];
  threat_distribution: CategoryDistribution[];
  risk_distribution: RiskDistribution;
  recent_analyses: AnalysisRecord[];
  security_alerts: SecurityAlertItem[];
}

export interface ChatMessage {
  id: number;
  user_message: string;
  assistant_message: string;
  context_analysis_id?: number | null;
  created_at: string;
}

export interface ReportItem {
  id: number;
  analysis_id: number;
  title: string;
  summary?: string;
  created_at: string;
  analysis?: AnalysisRecord;
}

export type PageId =
  | 'dashboard'
  | 'email'
  | 'screenshot'
  | 'website'
  | 'file'
  | 'assistant'
  | 'history'
  | 'reports'
  | 'settings';

// ==========================================
// Phase 2: Advanced Email Analyzer Types
// ==========================================

export interface EmailAnalysisRequest {
  subject: string;
  sender: string;
  body: string;
  full_raw_email?: string;
  attachments?: string[];
}

export interface DetectedIndicatorItem {
  category?: string;
  severity: 'HIGH' | 'MEDIUM' | 'LOW';
  name: string;
  explanation: string;
  evidence?: string | null;
}

export interface SenderAnalysisDetails {
  email: string;
  display_name?: string | null;
  domain: string;
  is_suspicious: boolean;
  flags: string[];
}

export interface StaticUrlEvaluation {
  url: string;
  domain: string;
  is_https: boolean;
  is_ip: boolean;
  risk_level: 'HIGH' | 'MEDIUM' | 'LOW';
  flags: string[];
}

export interface AttachmentEvaluation {
  filename: string;
  extension: string;
  is_dangerous: boolean;
  risk_level: 'HIGH' | 'MEDIUM' | 'LOW';
  flags: string[];
}

export interface HeaderAnalysisDetails {
  has_headers: boolean;
  reply_to?: string | null;
  reply_to_mismatch: boolean;
  spf_status?: string | null;
  dkim_status?: string | null;
  flags: string[];
}

export interface EmailAnalysisResult {
  id: number;
  analysis_type: 'email';
  name: string;
  input_summary: string;
  risk_score: number;
  risk_level: RiskLevel;
  threat_category: string;
  confidence: 'High' | 'Medium' | 'Moderate';
  verdict: Verdict;
  detailed_verdict: string;
  detected_indicators: DetectedIndicatorItem[];
  sender_analysis: SenderAnalysisDetails;
  extracted_urls: StaticUrlEvaluation[];
  extracted_attachments?: AttachmentEvaluation[];
  header_analysis?: HeaderAnalysisDetails | null;
  recommendations: string[];
  created_at: string;
}

// ==========================================
// Phase 3: Screenshot Phishing Analyzer Types
// ==========================================

export interface ImageMetadata {
  width: number;
  height: number;
  format: string;
  file_size_kb: number;
  aspect_ratio: string;
}

export interface VisualIndicatorItem {
  category: string;
  severity: 'HIGH' | 'MEDIUM' | 'LOW';
  name: string;
  explanation: string;
  evidence?: string | null;
  confidence_score: number;
}

export interface VisualBrandSignature {
  detected_brand?: string | null;
  is_impersonation_suspected: boolean;
  target_domains: string[];
  visual_clues: string[];
  disclaimer: string;
}

export interface ExtractedVisualText {
  raw_text: string;
  word_count: number;
  ocr_engine_used: string;
  ocr_confidence: string;
  observed_urls: string[];
}

export interface ScreenshotAnalysisResult {
  id: number;
  analysis_type: 'screenshot';
  name: string;
  input_summary: string;
  risk_score: number;
  risk_level: RiskLevel;
  threat_category: string;
  confidence: 'High' | 'Medium' | 'Moderate';
  verdict: Verdict;
  detailed_verdict: string;
  image_metadata: ImageMetadata;
  extracted_text: ExtractedVisualText;
  brand_analysis: VisualBrandSignature;
  visual_indicators: VisualIndicatorItem[];
  observed_urls: StaticUrlEvaluation[];
  limitations: string[];
  recommendations: string[];
  created_at: string;
}

// ==========================================
// Phase 4: Website / URL Analyzer Types
// ==========================================

export interface UrlAnalysisRequest {
  url: string;
}

export interface UrlIndicatorItem {
  category: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  name: string;
  explanation: string;
  evidence?: string | null;
  score_impact: number;
}

export interface DomainDetails {
  domain: string;
  registered_domain: string;
  subdomains: string[];
  subdomain_count: number;
  tld: string;
  is_ip: boolean;
  is_punycode: boolean;
  is_shortener: boolean;
  has_lookalike_brand: boolean;
  brand_target?: string | null;
}

export interface ProtocolDetails {
  scheme?: string | null;
  is_https: boolean;
  is_http: boolean;
  is_missing: boolean;
  transport_security: string;
  explanation: string;
}

export interface UrlStructureDetails {
  path: string;
  path_depth: number;
  query: string;
  has_query: boolean;
  has_userinfo: boolean;
  has_redirect_param: boolean;
  encoded_chars_count: number;
  url_length: number;
}

export interface UrlAnalysisResult {
  id: number;
  analysis_type: 'website';
  name: string;
  submitted_url: string;
  normalized_url: string;
  domain_details: DomainDetails;
  protocol_details: ProtocolDetails;
  structure_details: UrlStructureDetails;
  risk_score: number;
  risk_level: RiskLevel | 'Moderate' | 'Critical';
  threat_category: string;
  confidence: 'High' | 'Medium' | 'Moderate';
  verdict: Verdict | 'Low Risk' | 'Critical Risk';
  detailed_verdict: string;
  detected_indicators: UrlIndicatorItem[];
  recommendations: string[];
  limitations: string[];
  disclaimer: string;
  created_at: string;
}

// ==========================================
// Phase 5: File Phishing & Threat Analyzer Types
// ==========================================

export interface FileIndicatorItem {
  category: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
  name: string;
  explanation: string;
  evidence?: string | null;
  detection_method: string;
  score_impact: number;
}

export interface FileMetadataDetails {
  filename: string;
  detected_format: string;
  claimed_extension: string;
  file_size_bytes: number;
  file_size_formatted: string;
  sha256: string;
  magic_signature: string;
  is_extension_mismatch: boolean;
  mismatch_details?: string | null;
  extraction_status: string;
  format_specific_metadata: Record<string, any>;
}

export interface FileAnalysisResult {
  id: number;
  analysis_type: 'file';
  name: string;
  metadata: FileMetadataDetails;
  risk_score: number;
  risk_level: 'Low' | 'Moderate' | 'High' | 'Critical';
  threat_category: string;
  confidence: string;
  verdict: string;
  detailed_verdict: string;
  detected_indicators: FileIndicatorItem[];
  recommendations: string[];
  limitations: string[];
  disclaimer: string;
  created_at: string;
}



