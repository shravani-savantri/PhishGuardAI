import type {
  AnalysisRecord,
  DashboardStats,
  ChatMessage,
  ReportItem,
  AnalysisType,
  RiskLevel,
  EmailAnalysisRequest,
  EmailAnalysisResult,
  ScreenshotAnalysisResult,
  UrlAnalysisRequest,
  UrlAnalysisResult,
  FileAnalysisResult,
} from '../types';

const API_BASE = '/api';

async function fetchJson<T>(url: string, options?: RequestInit): Promise<T> {
  const response = await fetch(url, {
    headers: {
      'Content-Type': 'application/json',
      ...options?.headers,
    },
    ...options,
  });

  if (!response.ok) {
    let errorDetail = `HTTP Error ${response.status}`;
    try {
      const err = await response.json();
      if (err.detail) errorDetail = err.detail;
    } catch {
      // ignore json parse error
    }
    throw new Error(errorDetail);
  }

  if (response.status === 204) {
    return null as unknown as T;
  }

  return response.json();
}

export const api = {
  // Health
  getHealth: () => fetchJson<{ status: string; service: string }>(`${API_BASE}/health`),

  // Dashboard
  getDashboardStats: () => fetchJson<DashboardStats>(`${API_BASE}/dashboard/stats`),

  // Advanced Email Phishing Analyzer (Phase 2)
  analyzeEmail: (payload: EmailAnalysisRequest) =>
    fetchJson<EmailAnalysisResult>(`${API_BASE}/analyze/email`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  // Advanced Screenshot Phishing Analyzer (Phase 3)
  analyzeScreenshot: async (formData: FormData): Promise<ScreenshotAnalysisResult> => {
    const response = await fetch(`${API_BASE}/analyze/screenshot`, {
      method: 'POST',
      body: formData,
    });

    if (!response.ok) {
      let errorDetail = `HTTP Error ${response.status}`;
      try {
        const err = await response.json();
        if (err.detail) errorDetail = err.detail;
      } catch {}
      throw new Error(errorDetail);
    }

    return response.json();
  },

  // Advanced Website / URL Phishing Analyzer (Phase 4)
  analyzeWebsite: (payload: UrlAnalysisRequest) =>
    fetchJson<UrlAnalysisResult>(`${API_BASE}/analyze/website`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  // Advanced File Phishing & Threat Analyzer (Phase 5)
  analyzeFile: async (formData: FormData): Promise<FileAnalysisResult> => {
    const response = await fetch(`${API_BASE}/analyze/file`, {
      method: 'POST',
      body: formData,
    });

    if (!response.ok) {
      let errorDetail = `HTTP Error ${response.status}`;
      try {
        const err = await response.json();
        if (err.detail) errorDetail = err.detail;
      } catch {}
      throw new Error(errorDetail);
    }

    return response.json();
  },

  // Analyses
  getAnalyses: (params?: {
    type?: AnalysisType | 'all';
    risk_level?: RiskLevel | 'all';
    search?: string;
    sort_by?: string;
  }) => {
    const query = new URLSearchParams();
    if (params?.type && params.type !== 'all') query.append('analysis_type', params.type);
    if (params?.risk_level && params.risk_level !== 'all') query.append('risk_level', params.risk_level);
    if (params?.search) query.append('search', params.search);
    if (params?.sort_by) query.append('sort_by', params.sort_by);
    const qs = query.toString();
    return fetchJson<AnalysisRecord[]>(`${API_BASE}/analyses${qs ? `?${qs}` : ''}`);
  },

  getAnalysisById: (id: number) => fetchJson<AnalysisRecord>(`${API_BASE}/analyses/${id}`),

  createAnalysis: (payload: Partial<AnalysisRecord>) =>
    fetchJson<AnalysisRecord>(`${API_BASE}/analyses`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  deleteAnalysis: (id: number) =>
    fetchJson<void>(`${API_BASE}/analyses/${id}`, {
      method: 'DELETE',
    }),

  // AI Security Assistant Chat
  getChatHistory: () => fetchJson<ChatMessage[]>(`${API_BASE}/chat`),

  sendChatMessage: (user_message: string, context_analysis_id?: number | null) =>
    fetchJson<ChatMessage>(`${API_BASE}/chat`, {
      method: 'POST',
      body: JSON.stringify({ user_message, context_analysis_id }),
    }),

  clearChatHistory: () =>
    fetchJson<void>(`${API_BASE}/chat/clear`, {
      method: 'DELETE',
    }),

  // Reports
  getReports: () => fetchJson<ReportItem[]>(`${API_BASE}/reports`),

  getReportById: (id: number) => fetchJson<ReportItem>(`${API_BASE}/reports/${id}`),

  createReport: (analysis_id: number, title: string, summary?: string) =>
    fetchJson<ReportItem>(`${API_BASE}/reports`, {
      method: 'POST',
      body: JSON.stringify({ analysis_id, title, summary }),
    }),

  deleteReport: (id: number) =>
    fetchJson<void>(`${API_BASE}/reports/${id}`, {
      method: 'DELETE',
    }),
};
