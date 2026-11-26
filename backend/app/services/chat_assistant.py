import re
from typing import Optional
from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.models.analysis import Analysis
from app.models.report import Report


OUT_OF_SCOPE_RESPONSE = (
    "I'm designed to assist with cybersecurity and PhishGuard AI. "
    "Please ask me something related to online safety, security analysis, or using PhishGuard."
)

ANALYSIS_ACCURACY_NOTE = (
    "Note: Automated analysis helps spot common warning signs, but it can produce false positives "
    "or miss new threats. A low risk score does not guarantee something is completely safe."
)

# Offensive / malicious intent patterns that must be refused
MALICIOUS_REQUEST_PATTERNS = [
    r"\b(?:write|create|generate|draft|craft|build|make)\b.{0,40}\b(?:phishing\s+email|phishing\s+page|phishing\s+link|scam\s+email|fake\s+login|credential\s+harvester|malware|ransomware|trojan|keylogger|exploit|payload)\b",
    r"\b(?:how\s+to|help\s+me)\b.{0,30}\b(?:steal\s+password|steal\s+credentials|steal\s+otp|phish\s+someone|hack\s+into|hack\s+an\s+account|deploy\s+malware|spread\s+ransomware)\b",
    r"\b(?:bypass|evade|disable|defeat)\b.{0,30}\b(?:mfa|2fa|two[- ]factor|antivirus|edr|spam\s+filter|firewall|sandbox|security\s+filter|phishguard)\b",
]

# Explicit non-cybersecurity off-topic patterns (used when no security/PhishGuard context is present)
GREETING_PATTERNS = {
    "hi", "hello", "hey", "hi there", "hello there", "good morning",
    "good afternoon", "good evening", "help", "what can you do",
}

CYBERSECURITY_KEYWORDS = {
    "phish", "phishing", "spear", "scam", "scams", "spam", "fraud", "spoof", "spoofing",
    "impersonation", "social engineering", "urgency", "pretext", "smishing", "vishing",
    "quishing", "bec", "url", "urls", "link", "links", "domain", "domains", "typosquat",
    "typosquatting", "homograph", "http", "https", "ssl", "tls", "certificate", "ip address",
    "malware", "virus", "trojan", "ransomware", "spyware", "keylogger", "worm", "payload",
    "macro", "macros", "vba", "script", "scripts", "attachment", "attachments", "exe", "zip",
    "pdf", "docx", "docm", "xlsx", "password", "passwords", "passphrase", "mfa", "2fa",
    "two-factor", "otp", "credential", "credentials", "login", "breach", "leak", "account",
    "hack", "hacked", "compromised", "suspicious", "threat", "threats", "risk", "safe",
    "unsafe", "cyber", "cybersecurity", "security", "privacy", "firewall", "antivirus",
    "spf", "dkim", "dmarc", "header", "headers", "sender", "qr", "screenshot", "ocr",
    "click", "clicked", "opened", "downloaded", "verify", "verification", "bank", "pin",
    "sketchy", "weird", "unknown sender", "strange file", "protect", "protection",
    "defend", "defense", "mitigation", "containment", "triage", "incident", "soc",
}

PHISHGUARD_KEYWORDS = {
    "phishguard", "analyzer", "analyzers", "email analyzer", "screenshot analyzer",
    "website analyzer", "url analyzer", "file analyzer", "dashboard", "history",
    "report", "reports", "score", "risk score", "risk level", "verdict", "indicator",
    "indicators", "false positive", "false negative", "scan", "upload", "telemetry",
    "stat", "stats", "statistics", "analysis",
}

AMBIGUOUS_CONTEXT_KEYWORDS = {
    "this", "that", "it", "latest", "recent", "result", "results", "finding", "findings",
    "explain", "interpret", "mean", "meaning", "dangerous", "harmful", "what should i do",
    "next step", "next steps", "flagged", "why",
}


def _is_malicious_request(prompt_lower: str) -> bool:
    """Detect requests asking to create phishing, steal credentials, deploy malware, or bypass security."""
    # Allow clearly defensive/educational framing (e.g. "how do attackers bypass MFA and how do I defend")
    defensive_markers = ("protect", "prevent", "defend", "detect", "spot", "avoid", "stop", "mitigate")
    if any(marker in prompt_lower for marker in defensive_markers) and not re.search(r"\b(?:help\s+me|write|create|generate|craft)\b", prompt_lower):
        return False
    return any(re.search(pat, prompt_lower) for pat in MALICIOUS_REQUEST_PATTERNS)


def _is_relevant_prompt(prompt_lower: str, has_context_analysis: bool) -> bool:
    """Determine if the prompt is relevant to cybersecurity or PhishGuard AI."""
    cleaned = re.sub(r"[^\w\s]", "", prompt_lower).strip()
    if cleaned in GREETING_PATTERNS:
        return True

    if any(kw in prompt_lower for kw in CYBERSECURITY_KEYWORDS):
        return True

    if any(kw in prompt_lower for kw in PHISHGUARD_KEYWORDS):
        return True

    # Ambiguous questions (e.g. "Why is this suspicious?", "What should I do?")
    # are accepted when an analysis context is available.
    if has_context_analysis and any(kw in prompt_lower for kw in AMBIGUOUS_CONTEXT_KEYWORDS):
        return True

    return False


def _explain_indicator_plainly(indicator_text: str) -> str:
    """Provide a beginner-friendly reason why a detected indicator matters."""
    low = indicator_text.lower()
    if "urgency" in low or "coercive" in low or "suspended" in low:
        return "Attackers create fake urgency so you act quickly without checking if the message is real."
    if "credential" in low or "password" in low or "otp" in low or "login" in low:
        return "Legitimate organizations rarely ask you to confirm passwords or one-time codes via unexpected links or files."
    if "macro" in low or "vba" in low or "template" in low:
        return "Office macros and remote templates can run hidden code automatically if enabled."
    if "javascript" in low or "/launch" in low or "embedded" in low:
        return "Embedded scripts, launch actions, or hidden objects can execute commands or smuggle harmful files."
    if "formula" in low or "dde" in low or "webservice" in low or "call(" in low:
        return "Dangerous spreadsheet formulas can fetch external payloads or run system commands when opened."
    if "ip" in low or "tld" in low or "url" in low or "hyperlink" in low or "domain" in low or "http://" in low:
        return "Links using raw IP addresses, unencrypted HTTP, or lookalike/disposable domains often lead to fake login pages."
    if "zip" in low or "traversal" in low or "executable" in low or "double" in low or "encrypted" in low:
        return "Archives with executables, double extensions (like .pdf.exe), or hidden paths are common ways to disguise malware."
    if "trailing" in low:
        return "Extra hidden bytes appended after an image's end marker can be used to conceal secondary payloads."
    if "spf" in low or "dkim" in low or "dmarc" in low or "mismatch" in low or "sender" in low:
        return "Sender mismatches or failed email checks suggest the sender address may be spoofed or unauthorized."
    return "This pattern is commonly associated with deceptive or potentially unsafe content and warrants verification."


def _format_analysis_response(analysis: Analysis, focus_why: bool = False) -> str:
    """Explain an actual Analysis record from the database in clear, beginner-friendly language."""
    score = analysis.risk_score
    level = analysis.risk_level or "Low"
    level_lower = level.lower()
    indicators = analysis.indicators or []

    header = (
        f"### Analysis Summary: {analysis.name}\n\n"
        f"- **Analyzer Type:** {analysis.analysis_type.upper()}\n"
        f"- **Risk Score:** {score}/100 (**{level} Risk**)\n"
        f"- **Category:** {analysis.threat_category}\n"
        f"- **Verdict:** {analysis.verdict}"
    )

    if indicators:
        bullet_lines = []
        for ind in indicators[:6]:
            reason = _explain_indicator_plainly(ind) if focus_why or len(indicators) <= 4 else ""
            if reason:
                bullet_lines.append(f"- **{ind}**\n  - *Why it matters:* {reason}")
            else:
                bullet_lines.append(f"- {ind}")
        if len(indicators) > 6:
            bullet_lines.append(f"- *...and {len(indicators) - 6} additional indicator(s) recorded in full details.*")
        findings_section = "#### What Was Found:\n" + "\n".join(bullet_lines)
    else:
        findings_section = (
            "#### What Was Found:\n"
            "- No specific suspicious indicators were flagged by the static checks."
        )

    if level_lower in ("critical", "high"):
        actions_section = (
            "#### What You Should Do Next:\n"
            "- **Do not click** any links or download/open attachments from this item.\n"
            "- **Do not enter** passwords, OTPs, or financial details.\n"
            "- **Verify separately** using the organization's official website or a trusted phone number.\n"
            "- **Report it** to your email provider or IT/security team.\n"
            "- If you already entered your password, **change it immediately** on the official website and enable MFA."
        )
    elif level_lower in ("moderate", "medium"):
        actions_section = (
            "#### What You Should Do Next:\n"
            "- **Pause before interacting:** Avoid clicking links, running macros, or opening embedded files until verified.\n"
            "- **Verify the source** through an official website or known contact instead of replying directly.\n"
            "- **Never share** passwords or one-time verification codes."
        )
    else:
        actions_section = (
            "#### What You Should Do Next:\n"
            "- Even with a **Low** risk score, stay cautious—automated checks cannot guarantee something is 100% safe.\n"
            "- Confirm you recognize the sender or source before clicking links, opening files, or entering any account details."
        )

    return f"{header}\n\n{findings_section}\n\n{actions_section}\n\n> {ANALYSIS_ACCURACY_NOTE}"


def _format_dashboard_and_features_response(prompt_lower: str, db: Session) -> str:
    """Answer questions about live dashboard stats, history, reports, and PhishGuard features."""
    if any(kw in prompt_lower for kw in ("stat", "stats", "statistic", "number", "count", "how many", "dashboard")):
        total = db.query(Analysis).count()
        high_crit = db.query(Analysis).filter(Analysis.risk_level.in_(["High", "Critical"])).count()
        moderate = db.query(Analysis).filter(Analysis.risk_level.in_(["Moderate", "Medium"])).count()
        low = db.query(Analysis).filter(Analysis.risk_level == "Low").count()
        reports_count = db.query(Report).count()

        return (
            "### Your PhishGuard Dashboard Overview\n\n"
            f"- **Total Analyses:** {total}\n"
            f"- **High / Critical Risk Items:** {high_crit}\n"
            f"- **Moderate / Medium Risk Items:** {moderate}\n"
            f"- **Low Risk Items:** {low}\n"
            f"- **Saved Reports:** {reports_count}\n\n"
            "#### How to Read These Pages:\n"
            "- **Dashboard:** Shows your overall scan counts, recent alerts, and risk breakdown.\n"
            "- **History:** Lets you search, filter by analyzer type or risk level, and reopen past results.\n"
            "- **Reports:** Stores generated summaries you can review or export for documentation."
        )

    if "report" in prompt_lower:
        reports_count = db.query(Report).count()
        return (
            "### PhishGuard Reports\n\n"
            f"- You currently have **{reports_count}** saved report(s) in PhishGuard.\n"
            "- **What Reports do:** They turn an analysis result into a structured summary with risk score, findings, and recommended actions.\n"
            "- **How to create one:** Open any completed item from **History** or an analyzer result and generate a report from it."
        )

    if "history" in prompt_lower:
        total = db.query(Analysis).count()
        return (
            "### PhishGuard Analysis History\n\n"
            f"- Your database currently holds **{total}** recorded analysis item(s).\n"
            "- You can filter by **type** (Email, Screenshot, Website, File), **risk level**, or **search** by name, and click any item to inspect its full details or ask me about it."
        )

    return (
        "### How to Use PhishGuard AI\n\n"
        "- **Email Analyzer:** Paste suspicious email subject, sender, and body text to check for urgency tactics, credential requests, and risky links.\n"
        "- **Screenshot Analyzer:** Upload a screenshot (`.png`, `.jpg`, `.webp`) to extract visible text and check for brand impersonation or login lures.\n"
        "- **Website / URL Analyzer:** Paste a web address to inspect domain structure, lookalike spelling, IP links, and protocol safety without visiting the site.\n"
        "- **Universal File Analyzer:** Upload `.pdf`, `.docx`, `.docm`, `.xlsx`, `.txt`, `.csv`, `.png`, `.jpg`, or `.zip` files for safe static inspection (files are never executed).\n"
        "- **Dashboard, History & Reports:** Track overall counts, review past scans, and save incident summaries."
    )


def _answer_cybersecurity_topic(prompt_lower: str) -> Optional[str]:
    """Provide beginner-friendly answers to common cybersecurity questions."""
    if any(kw in prompt_lower for kw in ("clicked", "opened", "entered my password", "gave my password", "compromised", "got hacked", "what should i do")):
        return (
            "### Steps If You Interacted With Something Suspicious\n\n"
            "Stay calm and take these steps in order:\n\n"
            "- **Stop interacting:** Close the page or file right away and do not enter any more details.\n"
            "- **Change your password:** Go directly to the **official website** (type the address yourself) and set a new, strong password.\n"
            "- **Turn on MFA / 2FA:** Enable multi-factor authentication if it is not already active.\n"
            "- **Check account activity:** Look for unfamiliar logins, forwarding rules, or password changes.\n"
            "- **Scan or isolate if you ran a file:** Disconnect from the internet if you opened an unknown executable, and run a trusted antivirus scan.\n"
            "- **Report it:** Notify your IT/security team or bank (if financial details were shared)."
        )

    if any(kw in prompt_lower for kw in ("spear phishing", "phishing", "email scam", "scam email", "social engineering")):
        return (
            "### Understanding Phishing & Social Engineering\n\n"
            "- **Phishing** uses fake emails, texts, or websites pretending to be a trusted company (like a bank, school, or IT desk) to steal passwords, OTPs, or money.\n"
            "- **Spear phishing** is a targeted version customized with your name, role, or organization so it looks more believable.\n"
            "- **Social engineering** is the psychological trick behind it—using urgency (*\"account suspended in 24 hours\"*), fear, authority, or fake rewards to rush you.\n\n"
            "#### Common Warning Signs:\n"
            "- Urgent threats or requests for passwords, PINs, or one-time codes.\n"
            "- Sender email addresses that do not match the real organization's domain.\n"
            "- Unexpected links or attachments asking you to log in.\n\n"
            "- **Tip:** You can paste suspicious emails into PhishGuard's **Email Analyzer** to check their indicators."
        )

    if any(kw in prompt_lower for kw in ("url", "link", "domain", "typosquat", "website", "http", "https", "qr")):
        return (
            "### Spotting Suspicious URLs & Domains\n\n"
            "- **Check the real domain name:** Look closely at the part right before `.com`, `.org`, etc. Attackers use lookalikes such as `micros0ft-login.com` instead of `microsoft.com`.\n"
            "- **Watch for raw IP addresses:** Links like `http://198.51.100.10/login` are rarely used by legitimate services.\n"
            "- **Check encryption:** `http://` (without the `s`) sends data unencrypted—never enter passwords on an HTTP page (though `https://` alone does not guarantee a site is trustworthy).\n"
            "- **Be careful with shortened links & QR codes:** They hide the real destination until you open them.\n\n"
            "- **Tip:** Paste any suspicious link into PhishGuard's **Website / URL Analyzer** to inspect it safely without visiting it."
        )

    if any(kw in prompt_lower for kw in ("malware", "attachment", "macro", "zip", "pdf", "exe", "ransomware", "trojan", "virus")):
        return (
            "### Malware & Suspicious Attachments\n\n"
            "- **Malware** is harmful software (such as ransomware, spyware, or trojans) designed to steal data, spy on activity, or lock files.\n"
            "- **Risky file types:** Programs (`.exe`, `.bat`, `.ps1`), deceptive double extensions (`invoice.pdf.exe`), macro-enabled Office files (`.docm`), and unexpected `.zip` archives.\n"
            "- **Documents can carry hidden risks too:** PDFs can contain scripts or embedded files, and spreadsheets can contain dangerous formulas.\n\n"
            "#### Safe Habits:\n"
            "- Never enable **Macros / Enable Content** on unexpected documents.\n"
            "- Do not open attachments from unknown senders—verify first via another channel.\n"
            "- **Tip:** Upload suspicious files to PhishGuard's **Universal File Analyzer** for safe static inspection without running them."
        )

    if any(kw in prompt_lower for kw in ("password", "passphrase", "mfa", "2fa", "two-factor", "otp", "account safety", "protect")):
        return (
            "### Password Security & Account Safety\n\n"
            "- **Use unique passwords:** Never reuse the same password across email, banking, and other sites.\n"
            "- **Prefer long passphrases:** Aim for 12–16+ characters (a mix of unrelated words or a password manager).\n"
            "- **Enable MFA / 2FA:** Multi-factor authentication blocks most unauthorized logins even if a password leaks.\n"
            "- **Protect your OTPs:** Never share one-time verification codes with anyone—real support teams will never ask for them.\n"
            "- **Verify login pages:** Always go directly to the official site or bookmark rather than clicking links in unexpected messages."
        )

    return None


def generate_security_response(prompt: str, db: Session, context_analysis_id: Optional[int] = None) -> str:
    """Generate a grounded, beginner-friendly cybersecurity or PhishGuard response."""
    prompt_clean = (prompt or "").strip()
    prompt_lower = prompt_clean.lower()

    if not prompt_clean:
        return OUT_OF_SCOPE_RESPONSE

    # 1. Safety guard: refuse offensive/malicious requests
    if _is_malicious_request(prompt_lower):
        return (
            "I cannot help create phishing messages, steal credentials, deploy malware, or bypass security controls.\n\n"
            "#### Safe Defensive Alternatives:\n"
            "- I can explain **how to recognize phishing and social engineering** warning signs.\n"
            "- I can help **interpret a PhishGuard analysis** and explain why specific indicators are risky.\n"
            "- I can share **steps to secure accounts** with strong passwords and multi-factor authentication (MFA)."
        )

    # Fetch selected or latest analysis (read-only) so contextual questions can be evaluated
    target_analysis = None
    if context_analysis_id is not None:
        target_analysis = db.query(Analysis).filter(Analysis.id == context_analysis_id).first()
    if not target_analysis:
        target_analysis = db.query(Analysis).order_by(desc(Analysis.created_at), desc(Analysis.id)).first()

    # 2. Scope & relevance filtering
    if not _is_relevant_prompt(prompt_lower, has_context_analysis=(target_analysis is not None)):
        return OUT_OF_SCOPE_RESPONSE

    # 3. Greetings / general help
    cleaned_alpha = re.sub(r"[^\w\s]", "", prompt_lower).strip()
    if cleaned_alpha in GREETING_PATTERNS:
        return (
            "Hello! I'm the **PhishGuard AI Security Assistant**.\n\n"
            "I can help you with:\n"
            "- **Explaining PhishGuard results** (Email, Screenshot, Website/URL, and File analyses)\n"
            "- **Understanding cybersecurity concepts** (phishing, suspicious links, malware, passwords, and MFA)\n"
            "- **Using PhishGuard features** (Dashboard stats, History, Reports, and Analyzers)\n\n"
            "Ask a question or click one of the suggested prompts below to get started."
        )

    # 4. Analysis explanation (explicit analysis question OR ambiguous contextual question with selected/latest analysis)
    explicit_analysis_intent = any(
        kw in prompt_lower
        for kw in ("analysis", "result", "risk score", "risk level", "verdict", "indicator", "flagged", "my latest", "explain this")
    )
    ambiguous_context_intent = (
        any(kw in prompt_lower for kw in ("why is this", "is this safe", "is it safe", "what does this mean", "why was this"))
    )
    # Also handle "what should i do now" when an analysis context is explicitly selected
    selected_action_intent = (
        context_analysis_id is not None
        and any(kw in prompt_lower for kw in ("what should i do", "next step", "next steps"))
    )

    if explicit_analysis_intent or ambiguous_context_intent or selected_action_intent:
        if target_analysis:
            focus_why = "why" in prompt_lower or "suspicious" in prompt_lower or "indicator" in prompt_lower
            return _format_analysis_response(target_analysis, focus_why=focus_why)
        return (
            "I don't see any saved analysis in PhishGuard yet.\n\n"
            "- Run a scan using the **Email**, **Screenshot**, **Website/URL**, or **File Analyzer** first, "
            "and then ask me to explain the risk score, indicators, and next steps."
        )

    # 5. Dashboard, History, Reports, and PhishGuard usage guidance
    if any(kw in prompt_lower for kw in ("dashboard", "history", "report", "reports", "phishguard", "how to use", "analyzer", "analyzers", "stats", "statistics")):
        return _format_dashboard_and_features_response(prompt_lower, db)

    # 6. Beginner cybersecurity Q&A
    topic_reply = _answer_cybersecurity_topic(prompt_lower)
    if topic_reply:
        return topic_reply

    # 7. General relevant cybersecurity fallback (for valid informal security questions)
    return (
        f"Here is a safe defensive way to approach your question (*\"{prompt_clean}\"*):\n\n"
        "- **Verify before trusting:** Do not click unexpected links, open unknown attachments, or share passwords or one-time codes.\n"
        "- **Check using official channels:** Go directly to the company's official website or app instead of using links inside messages.\n"
        "- **Use PhishGuard to inspect safely:** You can test suspicious emails, URLs, screenshots, or files in PhishGuard's analyzers without opening or running them.\n\n"
        "> If you'd like, ask about a specific topic (like phishing, suspicious URLs, attachments, or passwords) or select an analysis for a detailed breakdown."
    )
