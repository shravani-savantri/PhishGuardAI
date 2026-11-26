# PhishGuard AI

> **“Analyze. Detect. Defend.”**

PhishGuard AI is an AI-powered cyber threat analysis platform designed specifically for defensive security operations, SOC analysts, and cybersecurity education. It is engineered with strict defensive safety guardrails: **it never executes uploaded files, harvests credentials, exploits remote systems, or performs unauthorized penetration scanning.**

---

## 🛡️ Project Overview & Architecture

PhishGuard AI is structured as a decoupled, modular full-stack web application:

```text
PhishGuardAI/
├── backend/                  # Python FastAPI REST API backend
│   ├── app/
│   │   ├── core/             # Configuration & Database connection
│   │   │   ├── config.py     # Pydantic Settings & environment variables
│   │   │   └── database.py   # SQLAlchemy SQLite session & ORM engine
│   │   ├── models/           # SQLAlchemy Data Models
│   │   │   ├── analysis.py   # Analysis telemetry (scores, verdicts, indicators)
│   │   │   ├── chat.py       # AI Security Assistant conversation logs
│   │   │   └── report.py     # Incident & executive briefing reports
│   │   ├── schemas/          # Pydantic Schemas for request/response serialization
│   │   │   ├── analysis.py
│   │   │   ├── chat.py
│   │   │   ├── report.py
│   │   │   └── dashboard.py
│   │   ├── routers/          # Modular API Routers
│   │   │   ├── dashboard.py  # /api/dashboard/stats
│   │   │   ├── analyses.py   # /api/analyses (CRUD, filters, queries)
│   │   │   ├── chat.py       # /api/chat (Defensive AI response generator)
│   │   │   └── reports.py    # /api/reports (Report generation & exports)
│   │   └── services/
│   │       └── seed_data.py  # Realistic SOC incident telemetry seeder
│   ├── .env.example          # Environment variables template
│   ├── main.py               # FastAPI entry point & CORS configuration
│   └── requirements.txt      # Backend Python dependencies
│
├── frontend/                 # React 19 + TypeScript + Tailwind CSS Frontend
│   ├── src/
│   │   ├── components/
│   │   │   ├── common/       # AnalysisDetailsModal, Badges
│   │   │   ├── dashboard/    # MetricCard, ThreatActivityChart, ThreatDistributionChart,
│   │   │   │                 # RiskDistributionBar, RecentAnalysesTable, SecurityAlertsPanel
│   │   │   ├── layout/       # Sidebar (collapsible), Topbar, MainLayout
│   │   │   └── ui/           # Button, Card, Modal, Input, FileUploadArea, ToastContainer
│   │   ├── context/          # NavigationContext, ToastContext
│   │   ├── pages/            # Application Views
│   │   │   ├── DashboardPage.tsx
│   │   │   ├── EmailAnalyzerPage.tsx
│   │   │   ├── ScreenshotAnalyzerPage.tsx
│   │   │   ├── WebsiteAnalyzerPage.tsx
│   │   │   ├── FileAnalyzerPage.tsx
│   │   │   ├── AssistantPage.tsx
│   │   │   ├── HistoryPage.tsx
│   │   │   ├── ReportsPage.tsx
│   │   │   └── SettingsPage.tsx
│   │   ├── services/         # Typed API Client (fetch/REST communication)
│   │   ├── types/            # Comprehensive TypeScript type definitions
│   │   ├── App.tsx           # Main App with Context Providers
│   │   ├── index.css         # Tailwind v4 Cyber SOC Theme & Glassmorphism
│   │   └── main.tsx          # React DOM root mounting
│   ├── package.json          # Frontend dependencies & scripts
│   ├── tsconfig.json         # Strict TypeScript configuration
│   └── vite.config.ts        # Vite configuration with Tailwind CSS & API proxy
│
├── run_backend.bat           # 1-Click Windows batch script to launch backend
├── run_frontend.bat          # 1-Click Windows batch script to launch frontend
├── .gitignore                # Workspace gitignore
└── README.md                 # Project documentation
```

---

## 🚀 Quickstart Guide

### Prerequisites
- **Python 3.10+** (Tested on Python 3.14)
- **Node.js 18+** & **npm**

---

### Step 1: Start the Backend (FastAPI + SQLite)

Open a terminal or run `run_backend.bat`:

```powershell
cd backend

# Create virtual environment (first time)
python -m venv venv

# Activate virtual environment
.\venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Start FastAPI server
uvicorn main:app --host 127.0.0.1 --port 8000 --reload
```

The backend starts at: **`http://127.0.0.1:8000`**
Interactive Swagger API documentation is available at: **`http://127.0.0.1:8000/docs`**

> **Note**: On startup, SQLite automatically initializes `phishguard.db` and populates realistic threat analyses across Email, Screenshot, Website, and File vectors.

---

### Step 2: Start the Frontend (Vite + React)

In a second terminal or run `run_frontend.bat`:

```powershell
cd frontend

# Install dependencies (first time)
npm.cmd install

# Start Vite development server
npm.cmd run dev
```

The frontend will launch at: **`http://localhost:5173`**

---

## 🌟 Key Features Implemented (Phase 1)

1. **Security Operations Center (SOC) Theme & UX**:
   - Deep navy/near-black background (`#07090e`), electric cyan/blue accents, purple glows, and threat-red/amber badges.
   - Glassmorphism panels (`backdrop-blur-md`), smooth hover states, and subtle radar indicators.
   - Responsive layout for desktop and mobile displays.

2. **Collapsible Left Sidebar**:
   - 🛡️ PhishGuard AI logo with tagline *"Analyze. Detect. Defend."*
   - Navigation links:
     - **Dashboard**
     - **Analyze Email**
     - **Analyze Screenshot**
     - **Analyze Website**
     - **Analyze File**
     - **AI Security Assistant**
     - **Analysis History**
     - **Reports**
     - **Settings**
   - Active route highlighting, collapse toggle, and defensive sandbox status indicator.

3. **Top Navigation Bar**:
   - Global search input (press Enter to jump to search filtered History).
   - Notification bell with unread badge and dropdown menu of live SOC alerts.
   - User profile badge ("SecOps Lead: Level 2").
   - Dark/OLED visual mode toggle.

4. **Security Overview Dashboard**:
   - **4 Metric Cards**: Total Analyses, High Risk Threats, Suspicious Items, Security Status.
   - **Threat Activity Trend Chart**: Recharts AreaChart of daily scan volume vs. identified threats.
   - **Threat Distribution Donut**: Vector breakdown across Email, Website, File, Screenshot.
   - **Risk Distribution Breakdown**: Severity ratio bar of Low, Medium, and High risks.
   - **Recent Analyses Table**: Quick actions to inspect full dossier or consult the AI assistant.
   - **Real-Time Security Alerts Stream**: Live feed of critical threat notices.

5. **Defensive Analyzer Interfaces**:
   - **Email Analyzer**: Sender header, subject, RFC822 raw body, `.eml` dropzone, SPF/DKIM verification toggles, and verdict gauge.
   - **Screenshot Analyzer**: Image dropzone (PNG, JPG, WebP), brand profile selector (PayPal, Microsoft, Google, MetaMask), canvas address-bar forgery detector preview.
   - **Website Analyzer**: URL inspection bar, SSL/TLS certificate transparency check, redirect tracer, and homograph typosquatting detector.
   - **Universal File Analyzer**: Multi-format dropzone (.pdf, .docx, .zip, .exe), SHA-256 calculation, Shannon entropy math, macro extraction preview, and non-destructive static analysis guarantee.

6. **AI Security Assistant**:
   - Cyber incident response chat with persistent database history.
   - Quick-action prompt chips:
     - *“Explain my latest analysis”*
     - *“Why is this suspicious?”*
     - *“What should I do now?”*
     - *“How can I protect myself?”*
   - Context-aware explanations linked directly to selected analyses from the dashboard or history.

7. **Analysis History & Audit Log**:
   - Multi-vector filtering (Email, Screenshot, Website, File).
   - Severity filtering (High, Medium, Low).
   - Sort by newest, oldest, or threat score.
   - Delete record with automatic database purge and toast confirmation.
   - Full Analysis Dossier modal preview.

8. **Executive Reports**:
   - Standardized threat report cards with summary previews and risk scores.
   - Full-screen briefing modal with print layout support.
   - JSON export functionality.

9. **Settings & Governance**:
   - PhishGuard AI Defensive Charter disclosure.
   - Backend node connection & database health monitoring.
   - Customizable high-risk threshold alert values.

---

## 🔒 Defensive Security Guardrails

PhishGuard AI follows a strict **Non-Destructive Defensive Architecture**:
- **Zero Detonation**: Uploaded archives and binaries undergo in-memory static inspection (PE headers, Shannon entropy, string extraction). Payloads are never executed.
- **Zero Credential Retention**: Form inputs and OCR targets are evaluated exclusively for threat signature detection; credentials are never harvested or stored.
- **Defensive & Educational Mission**: Built for blue-team security analysts, enterprise email administrators, and defensive security training.
