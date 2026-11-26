from datetime import datetime, timezone, timedelta
from sqlalchemy.orm import Session
from app.models.analysis import Analysis
from app.models.chat import ChatMessage
from app.models.report import Report

def seed_database(db: Session):
    """Seed database with realistic cybersecurity analysis records if empty."""
    if db.query(Analysis).count() > 0:
        return

    now = datetime.now(timezone.utc)

    analyses_data = [
        {
            "analysis_type": "email",
            "name": "Urgent: Microsoft 365 Mandatory Password Expiration Notice",
            "input_summary": "Inbound message from 'IT-Helpdesk <alert@security-office-login.net>' requesting credential verification within 45 minutes.",
            "risk_score": 94,
            "risk_level": "High",
            "threat_category": "Credential Harvesting",
            "verdict": "Malicious",
            "indicators": [
                "Display name spoofing (IT-Helpdesk <alert@security-office-login.net>)",
                "Urgent psychological manipulation ('action required within 45 minutes')",
                "Mismatch between anchor link text and destination domain",
                "SPF check failed (softfail ~all on sender IP)",
                "Reverse DNS points to unverified consumer residential IP range"
            ],
            "recommendations": [
                "Do not interact with any embedded links or attachments",
                "Add sender domain 'security-office-login.net' to email gateway blocklist",
                "Revoke active session tokens if user entered credentials",
                "Submit sample to threat intelligence feed"
            ],
            "created_at": now - timedelta(hours=2)
        },
        {
            "analysis_type": "file",
            "name": "Vendor_Invoice_INV-9024_Overdue.pdf.zip",
            "input_summary": "ZIP archive containing hidden double extension payload with high entropy executable.",
            "risk_score": 89,
            "risk_level": "High",
            "threat_category": "Malware Delivery",
            "verdict": "Malicious",
            "indicators": [
                "Double extension disguise (Invoice.pdf.exe inside archive)",
                "Shannon entropy score of 7.84 indicates packed/encrypted code",
                "Embedded PowerShell download cradle detected in resource section",
                "PE header timestamp anomalous / stripped"
            ],
            "recommendations": [
                "Quarantine file immediately across mail server and endpoints",
                "Isolate endpoint if the archive was extracted",
                "Query EDR logs for recent powershell.exe spawn events",
                "Block associated C2 IP addresses at perimeter firewall"
            ],
            "created_at": now - timedelta(hours=5)
        },
        {
            "analysis_type": "website",
            "name": "https://accounts-metamask-auth.io/connect-vault",
            "input_summary": "Crypto wallet connect portal targeting Web3 users with automated seed phrase grabber.",
            "risk_score": 92,
            "risk_level": "High",
            "threat_category": "Brand Impersonation",
            "verdict": "Malicious",
            "indicators": [
                "Domain registered 48 hours ago via privacy protection proxy",
                "Typo-squatting impersonating MetaMask official infrastructure",
                "Direct client-side extraction of 12/24 word mnemonic recovery phrases",
                "Free short-lived DV certificate from Let's Encrypt"
            ],
            "recommendations": [
                "Sinkhole domain at enterprise DNS resolver",
                "Submit abuse report to cloud hosting provider",
                "Issue security awareness advisory on Web3 credential theft"
            ],
            "created_at": now - timedelta(hours=8)
        },
        {
            "analysis_type": "screenshot",
            "name": "paypal-security-verification-flow.png",
            "input_summary": "Visual capture of spoofed PayPal two-factor challenge interface.",
            "risk_score": 78,
            "risk_level": "Medium",
            "threat_category": "Visual Brand Impersonation",
            "verdict": "Suspicious",
            "indicators": [
                "Pixel-level matching with authentic PayPal brand colors and layout",
                "Detected unaligned form elements and low-resolution badge images",
                "Presence of fake SMS OTP verification prompt outside official domain",
                "Subtle font rendering artifacts indicating non-standard styling"
            ],
            "recommendations": [
                "Instruct user to verify official URL bar before providing 2FA codes",
                "Recommend hardware FIDO2 tokens to eliminate SMS OTP phishing",
                "Inspect DOM hierarchy for unauthorized iframe injection"
            ],
            "created_at": now - timedelta(hours=14)
        },
        {
            "analysis_type": "email",
            "name": "Internal IT Maintenance Window - Core Switches Upgrade",
            "input_summary": "Corporate internal notification regarding scheduled server maintenance on Saturday night.",
            "risk_score": 8,
            "risk_level": "Low",
            "threat_category": "Legitimate Corporate Mail",
            "verdict": "Clean",
            "indicators": [
                "DKIM, SPF, and DMARC cryptographically verified (p=reject domain)",
                "Sender IP matches internal enterprise Exchange relay",
                "All URLs resolve to verified internal documentation Wiki",
                "No urgency coercion, credential inputs, or attachments"
            ],
            "recommendations": [
                "Standard safe communication; no defensive action required"
            ],
            "created_at": now - timedelta(days=1, hours=3)
        },
        {
            "analysis_type": "website",
            "name": "https://secure-portal-contractor-login.net/v2",
            "input_summary": "Uncategorized staging portal for external sub-contractor timesheet entry.",
            "risk_score": 62,
            "risk_level": "Medium",
            "threat_category": "Suspicious Domain",
            "verdict": "Suspicious",
            "indicators": [
                "Newly observed domain (< 15 days active)",
                "Certificate Common Name mismatch with target organization",
                "Aggressive JavaScript fingerprinting script embedded in landing page"
            ],
            "recommendations": [
                "Restrict access pending confirmation from Vendor Management Office",
                "Run deep sandbox scan of third-party script assets"
            ],
            "created_at": now - timedelta(days=1, hours=9)
        },
        {
            "analysis_type": "screenshot",
            "name": "microsoft-session-expired-modal.png",
            "input_summary": "Screenshot depicting simulated Windows Security credential prompt.",
            "risk_score": 86,
            "risk_level": "High",
            "threat_category": "Credential Harvesting",
            "verdict": "Malicious",
            "indicators": [
                "Simulated operating system modal rendered inside browser viewport",
                "Reverse-proxy phishing toolkit signature detected (EvilProxy / Mifi)",
                "Bypasses standard password managers due to canvas-rendered inputs"
            ],
            "recommendations": [
                "Enforce FIDO2 WebAuthn authentication policies",
                "Audit recent sign-in events for conditional access anomalies"
            ],
            "created_at": now - timedelta(days=2, hours=1)
        },
        {
            "analysis_type": "file",
            "name": "Q1_Enterprise_Financial_Summary.pdf",
            "input_summary": "Official PDF document submitted for pre-opening static inspection.",
            "risk_score": 14,
            "risk_level": "Low",
            "threat_category": "Clean Document",
            "verdict": "Clean",
            "indicators": [
                "Standard PDF 1.7 structural syntax compliant",
                "No embedded JavaScript /OpenAction or /Launch streams",
                "Embedded font subsets and graphic objects verified safe"
            ],
            "recommendations": [
                "File is safe for release to user endpoint"
            ],
            "created_at": now - timedelta(days=2, hours=7)
        }
    ]

    analyses_objs = []
    for item in analyses_data:
        obj = Analysis(**item)
        db.add(obj)
        analyses_objs.append(obj)
    db.commit()

    # Refresh to obtain IDs
    for obj in analyses_objs:
        db.refresh(obj)

    # Seed Reports
    report_data = [
        {
            "analysis_id": analyses_objs[0].id,
            "title": "SOC Incident Report #2026-081: Credential Harvesting Phish Target",
            "summary": "High-confidence credential harvesting attack impersonating Microsoft 365 infrastructure. Indicators show display spoofing and malicious link routing designed to bypass traditional gateway filtering.",
            "created_at": now - timedelta(hours=1, minutes=45)
        },
        {
            "analysis_id": analyses_objs[1].id,
            "title": "Malware Analysis Brief: Double-Extension Archive Payload",
            "summary": "Technical triage of high-entropy ZIP archive disguising an executable invoice. Detection of embedded PowerShell cradle indicates intent to establish second-stage C2 beaconing.",
            "created_at": now - timedelta(hours=4, minutes=30)
        },
        {
            "analysis_id": analyses_objs[2].id,
            "title": "Brand Impersonation Advisory: Fake MetaMask Vault Phishing",
            "summary": "Web domain typo-squatting campaign attempting unauthorized retrieval of cryptocurrency private keys. Infrastructure sinkholed and submitted for registrar takedown.",
            "created_at": now - timedelta(hours=7, minutes=15)
        },
        {
            "analysis_id": analyses_objs[3].id,
            "title": "Visual Analysis Triage: Fake PayPal OTP Authentication Frame",
            "summary": "Optical inspection of suspicious verification challenge. Heuristics identified font irregularities and spoofed brand imagery mimicking official financial payment rails.",
            "created_at": now - timedelta(hours=13, minutes=10)
        }
    ]

    for rep in report_data:
        db.add(Report(**rep))

    # Seed Chat History
    chat_data = [
        {
            "user_message": "Can you explain why the Microsoft 365 email was classified as High Risk?",
            "assistant_message": "The Microsoft 365 notification scored **94/100 (High Risk)** primarily due to three severe red flags:\n\n1. **Display Name Spoofing**: The sender header claimed to be 'IT-Helpdesk', but the actual routing address originated from `alert@security-office-login.net`, a newly registered external domain.\n2. **Urgency Coercion**: The email demanded credential verification within 45 minutes to provoke panic and bypass normal skepticism.\n3. **SPF Failure**: The sending IP failed SPF validation (`~all` softfail), proving the message was not dispatched from Microsoft's certified Exchange nodes.",
            "context_analysis_id": analyses_objs[0].id,
            "created_at": now - timedelta(hours=1, minutes=30)
        },
        {
            "user_message": "What should our immediate defensive action be for the Invoice ZIP file?",
            "assistant_message": "For **Vendor_Invoice_INV-9024_Overdue.pdf.zip**, execute the following containment protocol:\n\n* **Quarantine**: Block the SHA-256 hash at the perimeter firewall and mail filter.\n* **Endpoint Inspection**: If any staff member downloaded or extracted the archive, isolate their machine from the VLAN immediately.\n* **Process Hunting**: Check your EDR dashboard for child processes of `explorer.exe` or `powershell.exe` spawned within that timeframe.",
            "context_analysis_id": analyses_objs[1].id,
            "created_at": now - timedelta(hours=4)
        }
    ]

    for chat in chat_data:
        db.add(ChatMessage(**chat))

    db.commit()
