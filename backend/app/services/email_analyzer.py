import re
import urllib.parse
import email
from email import policy
from typing import List, Dict, Any, Tuple, Optional
from app.schemas.email_analysis import (
    DetectedIndicatorItem,
    SenderAnalysisDetails,
    StaticUrlEvaluation,
    AttachmentEvaluation,
    HeaderAnalysisDetails,
)

# Common targeted brands and their legitimate domain suffixes
TARGET_BRANDS: Dict[str, List[str]] = {
    "Microsoft 365": ["microsoft.com", "office.com", "live.com", "outlook.com", "azure.com", "sharepoint.com"],
    "Google": ["google.com", "gmail.com", "googlemail.com"],
    "PayPal": ["paypal.com", "paypal-communication.com"],
    "Apple": ["apple.com", "icloud.com"],
    "Amazon": ["amazon.com", "aws.amazon.com"],
    "Netflix": ["netflix.com"],
    "Meta / Facebook": ["meta.com", "facebook.com", "instagram.com", "whatsapp.com"],
    "Bank of America": ["bankofamerica.com"],
    "Chase": ["chase.com"],
    "Wells Fargo": ["wellsfargo.com"],
    "MetaMask": ["metamask.io"],
    "Coinbase": ["coinbase.com"],
    "DHL": ["dhl.com"],
    "FedEx": ["fedex.com"],
    "UPS": ["ups.com"],
}

# High-risk TLDs commonly seen in throwaway phishing infrastructure
SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "buzz", "work", "rest", "country", "stream",
    "bid", "link", "cfd", "sbs", "monster", "fit", "gq", "ml", "cf", "tk"
}

# Major consumer free webmail providers
FREE_WEBMAILS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com", "proton.me", "mail.com"
}

# High risk and weaponized attachment extensions
DANGEROUS_EXTENSIONS = {
    "exe", "scr", "vbs", "js", "bat", "cmd", "iso", "img", "hta", "docm",
    "xlsm", "wsf", "ps1", "cpl", "msc", "jar", "reg", "vbe", "jse", "lnk"
}

ARCHIVE_EXTENSIONS = {"zip", "rar", "7z", "tar", "gz"}

class EmailAnalyzerEngine:
    """Defensive static analysis engine for email content, headers, embedded URLs, and attachments.
    
    Implements multi-factor evidence convergence with false-positive suppression:
    Individual weak indicators never independently trigger a Malicious verdict.
    All URL and attachment inspections are performed 100% offline and statically.
    """

    def __init__(
        self,
        subject: str,
        sender: str,
        body: str,
        raw_headers: Optional[str] = None,
        attachments: Optional[List[str]] = None
    ):
        self.subject = subject.strip()
        self.sender = sender.strip()
        self.body = body.strip()
        self.raw_headers = raw_headers or ""
        self.supplied_attachments = attachments or []
        self.combined_text = f"{self.subject}\n{self.body}".lower()

        self.indicators: List[DetectedIndicatorItem] = []
        self.extracted_urls: List[StaticUrlEvaluation] = []
        self.extracted_attachments: List[AttachmentEvaluation] = []
        self.sender_analysis: Optional[SenderAnalysisDetails] = None
        self.header_analysis: HeaderAnalysisDetails = HeaderAnalysisDetails()
        self.indicator_categories_triggered = set()

        self.primary_category = "Potentially Legitimate"
        self.risk_score = 0
        self.risk_level = "Low"
        self.confidence = "Moderate"
        self.verdict = "Clean"
        self.detailed_verdict = ""
        self.recommendations: List[str] = []

    def run_analysis(self) -> Dict[str, Any]:
        # 1. Parse raw MIME/RFC822 if available
        self._parse_rfc822_if_present()

        # 2. Analyze sender
        self._analyze_sender()

        # 3. Analyze headers (Reply-To, SPF, DKIM)
        self._analyze_headers()

        # 4. Analyze urgency and pressure language
        self._analyze_urgency_language()

        # 5. Analyze credential requests
        self._analyze_credential_requests()

        # 6. Analyze social engineering patterns
        self._analyze_social_engineering()

        # 7. Extract and statically analyze embedded URLs (offline only)
        self._analyze_embedded_urls()

        # 8. Analyze attachments (static extension and double extension check)
        self._analyze_attachments()

        # 9. Analyze potential brand impersonation
        self._analyze_brand_impersonation()

        # 10. Compute deterministic score & categories with false-positive suppression
        self._calculate_risk_and_verdict()

        # 11. Generate dynamic recommendations
        self._generate_recommendations()

        return {
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "threat_category": self.primary_category,
            "confidence": self.confidence,
            "verdict": self.verdict,
            "detailed_verdict": self.detailed_verdict,
            "detected_indicators": self.indicators,
            "sender_analysis": self.sender_analysis,
            "extracted_urls": self.extracted_urls,
            "extracted_attachments": self.extracted_attachments,
            "header_analysis": self.header_analysis,
            "recommendations": self.recommendations,
        }

    def _parse_rfc822_if_present(self):
        """Parse raw email string if provided or if body contains RFC822 message structure."""
        text_to_parse = self.raw_headers if self.raw_headers else ""
        if not text_to_parse and ("From:" in self.body and "Subject:" in self.body):
            text_to_parse = self.body

        if not text_to_parse:
            return

        try:
            msg = email.message_from_string(text_to_parse, policy=policy.default)
            self.header_analysis.has_headers = True

            # Extract Reply-To
            reply_to = msg.get("Reply-To")
            if reply_to:
                self.header_analysis.reply_to = str(reply_to)

            # Extract Authentication Results
            auth_res = msg.get("Authentication-Results") or msg.get("Received-SPF")
            if auth_res:
                auth_str = str(auth_res).lower()
                if "spf=fail" in auth_str or "spf=softfail" in auth_str:
                    self.header_analysis.spf_status = "FAIL"
                elif "spf=pass" in auth_str:
                    self.header_analysis.spf_status = "PASS"

                if "dkim=fail" in auth_str:
                    self.header_analysis.dkim_status = "FAIL"
                elif "dkim=pass" in auth_str:
                    self.header_analysis.dkim_status = "PASS"

            # Extract attachments from MIME parts
            if msg.is_multipart():
                for part in msg.walk():
                    filename = part.get_filename()
                    if filename and filename not in self.supplied_attachments:
                        self.supplied_attachments.append(filename)
        except Exception:
            pass

    def _analyze_sender(self):
        sender_raw = self.sender
        display_name = None
        email_addr = sender_raw

        match = re.search(r'^(.*?)\s*<([a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)>', sender_raw)
        if match:
            display_name = match.group(1).strip().strip('"').strip("'")
            email_addr = match.group(2).strip()
        else:
            email_match = re.search(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+', sender_raw)
            if email_match:
                email_addr = email_match.group(0)

        domain = ""
        if "@" in email_addr:
            domain = email_addr.split("@")[-1].lower().strip()

        flags = []
        is_suspicious = False

        if not domain or "." not in domain:
            flags.append("Malformed sender address format (missing valid domain structure)")
            is_suspicious = True
            self.indicator_categories_triggered.add("sender_anomaly")
            self.indicators.append(
                DetectedIndicatorItem(
                    category="Sender & Domain",
                    severity="HIGH",
                    name="Malformed Sender Address Structure",
                    explanation=f"The sender address '{sender_raw}' does not conform to standard RFC domain syntax.",
                    evidence=sender_raw
                )
            )
        else:
            # Check suspicious disposable TLD
            tld = domain.split(".")[-1].lower()
            if tld in SUSPICIOUS_TLDS:
                flags.append(f"Domain uses high-risk Top-Level Domain (.{tld})")
                is_suspicious = True
                self.indicator_categories_triggered.add("sender_anomaly")
                self.indicators.append(
                    DetectedIndicatorItem(
                        category="Sender & Domain",
                        severity="MEDIUM",
                        name="Potential High-Risk Sender TLD",
                        explanation=f"Sender domain '{domain}' uses a Top-Level Domain (.{tld}) frequently observed in low-cost disposable campaigns.",
                        evidence=f".{tld} ({domain})"
                    )
                )

            # Check excessive hyphens in domain
            if domain.count("-") >= 2:
                flags.append(f"Excessive hyphens in sender domain ({domain.count('-')} hyphens)")
                is_suspicious = True
                self.indicator_categories_triggered.add("sender_anomaly")
                self.indicators.append(
                    DetectedIndicatorItem(
                        category="Sender & Domain",
                        severity="MEDIUM",
                        name="Anomalous Domain Syntax (Multi-Hyphenation)",
                        explanation=f"The sender domain '{domain}' exhibits repetitive hyphenation commonly seen in filter evasion patterns.",
                        evidence=domain
                    )
                )

            # Check free webmail claiming executive/IT authority
            if domain in FREE_WEBMAILS and display_name:
                display_lower = display_name.lower()
                corporate_keywords = [
                    "it support", "helpdesk", "administrator", "security", "officer",
                    "microsoft", "paypal", "apple", "payroll", "hr team", "compliance", "bank"
                ]
                if any(kw in display_lower for kw in corporate_keywords):
                    flags.append(f"Free webmail provider ({domain}) claiming institutional identity ({display_name})")
                    is_suspicious = True
                    self.indicator_categories_triggered.add("authority_spoof")
                    self.indicators.append(
                        DetectedIndicatorItem(
                            category="Sender & Domain",
                            severity="HIGH",
                            name="Authority Spoofing via Consumer Webmail",
                            explanation=f"The sender asserts organizational authority as '{display_name}' but dispatches from a free public webmail address ({email_addr}).",
                            evidence=f"Claimed: '{display_name}' via <{email_addr}>"
                        )
                    )

        if not flags:
            flags.append("Standard domain syntax; no structural anomalies detected")

        self.sender_analysis = SenderAnalysisDetails(
            email=email_addr,
            display_name=display_name if display_name else None,
            domain=domain,
            is_suspicious=is_suspicious,
            flags=flags
        )

    def _analyze_headers(self):
        """Analyze Reply-To mismatch and authentication failure signals."""
        sender_domain = self.sender_analysis.domain if self.sender_analysis else ""
        header_flags = []

        if self.header_analysis.reply_to and sender_domain:
            reply_to_lower = self.header_analysis.reply_to.lower()
            # Extract domain from Reply-To
            rt_match = re.search(r'@([a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)', reply_to_lower)
            if rt_match:
                rt_domain = rt_match.group(1)
                if rt_domain != sender_domain and not sender_domain.endswith(f".{rt_domain}") and not rt_domain.endswith(f".{sender_domain}"):
                    self.header_analysis.reply_to_mismatch = True
                    header_flags.append(f"Reply-To destination ({rt_domain}) differs from sender domain ({sender_domain})")
                    self.indicator_categories_triggered.add("header_anomaly")
                    self.indicators.append(
                        DetectedIndicatorItem(
                            category="Header Security",
                            severity="HIGH",
                            name="Reply-To Routing Mismatch (Egress Misdirection)",
                            explanation=f"Responses are directed to '{rt_domain}' rather than the sender's origin domain '{sender_domain}', a technique used to hijack email correspondence.",
                            evidence=f"From: {sender_domain} | Reply-To: {rt_domain}"
                        )
                    )

        # Check SPF / DKIM failures
        if self.header_analysis.spf_status == "FAIL":
            header_flags.append("SPF validation failure explicitly indicated in headers")
            self.indicator_categories_triggered.add("auth_failure")
            self.indicators.append(
                DetectedIndicatorItem(
                    category="Header Security",
                    severity="HIGH",
                    name="Cryptographic Sender Authentication Failure (SPF Fail)",
                    explanation="The transmitting mail server failed SPF policy validation for the claimed sending domain.",
                    evidence="SPF: FAIL"
                )
            )

        if self.header_analysis.dkim_status == "FAIL":
            header_flags.append("DKIM cryptographic signature check failed")
            self.indicator_categories_triggered.add("auth_failure")
            self.indicators.append(
                DetectedIndicatorItem(
                    category="Header Security",
                    severity="HIGH",
                    name="Cryptographic Signature Invalidation (DKIM Fail)",
                    explanation="DKIM cryptographic verification failed, indicating possible header tampering or spoofing.",
                    evidence="DKIM: FAIL"
                )
            )

        self.header_analysis.flags = header_flags

    def _analyze_urgency_language(self):
        high_urgency_patterns = [
            (r"\b(account|mailbox|service)\s+(suspended|terminated|disabled|locked|closed)\b", "Account Suspension Threat"),
            (r"\b(immediate(ly)?|urgent(ly)?)\s+(action|attention|verification|response|update)\b", "Immediate Action Demand"),
            (r"\bfinal\s+warning\b", "Final Warning Coercion"),
            (r"\bwithin\s+(24|48|12|1|2|3)\s*(hours?|hrs?|mins?|minutes?)\b", "Arbitrary Countdown Constraint"),
            (r"\baction\s+required\s+immediately\b", "Immediate Action Required"),
            (r"\bsecurity\s+alert:\s+unauthorized\b", "Fabricated Security Intrusion Alert"),
            (r"\bexpires\s+(in\s+\d+|today|within\s+24)\b", "Impending Expiration Threat")
        ]

        found_high = False
        for pattern, name in high_urgency_patterns:
            m = re.search(pattern, self.combined_text)
            if m:
                self.indicator_categories_triggered.add("urgency")
                self.indicators.append(
                    DetectedIndicatorItem(
                        category="Urgency & Pressure",
                        severity="HIGH",
                        name="Psychological Urgency & Pressure Manipulation",
                        explanation=f"Detected artificial time-pressure cues ('{name}') engineered to provoke hasty compliance.",
                        evidence=m.group(0)
                    )
                )
                found_high = True
                break

        if not found_high:
            moderate_urgency = [
                r"\bimportant\s+update\b", r"\bverify\s+now\b",
                r"\bplease\s+confirm\b", r"\brespond\s+promptly\b",
                r"\baction\s+required\b"
            ]
            for p in moderate_urgency:
                m = re.search(p, self.combined_text)
                if m:
                    self.indicator_categories_triggered.add("moderate_urgency")
                    self.indicators.append(
                        DetectedIndicatorItem(
                            category="Urgency & Pressure",
                            severity="LOW",
                            name="Potential Urgency Cues",
                            explanation="Message contains standard promptness requests. Evaluated in context with other evidence.",
                            evidence=m.group(0)
                        )
                    )
                    break

    def _analyze_credential_requests(self):
        credential_patterns = [
            (r"\b(enter|confirm|verify|update|reset|provide)\s+(your\s+)?(password|passcode|pin|credentials)\b", "Password / Login Credential Demands"),
            (r"\b(two-factor|2fa|mfa|one-time|otp|security)\s+(code|passcode|token)\b", "Authentication Token / OTP Solicitation"),
            (r"\b(secret\s+recovery\s+phrase|seed\s+phrase|private\s+key)\b", "Cryptographic Seed Phrase Demands"),
            (r"\bverify\s+(your\s+)?(account|identity|login|profile)\b", "Account Verification Challenge"),
            (r"\b(re-enter|confirm)\s+(your\s+)?(credit\s+card|bank\s+account|ssn|social\s+security)\b", "Sensitive PII / Financial Solicitation"),
        ]

        for pattern, name in credential_patterns:
            m = re.search(pattern, self.combined_text)
            if m:
                self.indicator_categories_triggered.add("credentials")
                self.indicators.append(
                    DetectedIndicatorItem(
                        category="Credential Theft",
                        severity="HIGH",
                        name=f"Credential Solicitation: {name}",
                        explanation=f"The email explicitly prompts the recipient to divulge or verify sensitive authentication secrets ({name}).",
                        evidence=m.group(0)
                    )
                )
                break

    def _analyze_social_engineering(self):
        fear_patterns = [
            r"\blegal\s+action\b", r"\blaw\s+enforcement\b", r"\bpermanently\s+deleted\b",
            r"\bfined\b", r"\bpenalt(y|ies)\b", r"\brestrict\s+all\s+access\b"
        ]
        for p in fear_patterns:
            m = re.search(p, self.combined_text)
            if m:
                self.indicator_categories_triggered.add("coercion")
                self.indicators.append(
                    DetectedIndicatorItem(
                        category="Social Engineering",
                        severity="HIGH",
                        name="Coercive Threat Tactic",
                        explanation="Adversary leverages punitive threats (e.g. legal consequences, permanent account revocation) to suppress critical validation.",
                        evidence=m.group(0)
                    )
                )
                break

        financial_patterns = [
            r"\bunpaid\s+invoice\b", r"\bwire\s+transfer\b", r"\boverdue\s+payment\b",
            r"\bcryptocurrency\s+payment\b", r"\bgift\s+card\b", r"\bbitcoin\s+address\b",
            r"\bpayroll\s+deposit\b"
        ]
        for p in financial_patterns:
            m = re.search(p, self.combined_text)
            if m:
                self.indicator_categories_triggered.add("financial")
                self.indicators.append(
                    DetectedIndicatorItem(
                        category="Social Engineering",
                        severity="MEDIUM",
                        name="Financial Pressure Signal",
                        explanation="Message invokes unexpected monetary obligations, overdue invoices, or irregular payment settlement demands.",
                        evidence=m.group(0)
                    )
                )
                break

        isolation_patterns = [
            r"\bdo\s+not\s+(call|contact|notify)\s+(it|helpdesk|management|anyone)\b",
            r"\bkeep\s+this\s+(strictly\s+)?confidential\b"
        ]
        for p in isolation_patterns:
            m = re.search(p, self.combined_text)
            if m:
                self.indicator_categories_triggered.add("isolation")
                self.indicators.append(
                    DetectedIndicatorItem(
                        category="Social Engineering",
                        severity="HIGH",
                        name="Communication Isolation Request",
                        explanation="The sender attempts to prevent out-of-band verification by demanding secrecy or discouraging contact with internal IT.",
                        evidence=m.group(0)
                    )
                )
                break

    def _analyze_embedded_urls(self):
        raw_urls = re.findall(r'(?:https?://|hxxps?://|[a-zA-Z0-9.-]+\[\.\][a-zA-Z0-9.-]+)[^\s<>"\'()]+', self.body)
        standard_urls = re.findall(r'https?://[^\s<>"\'()]+', self.body)
        all_candidates = list(dict.fromkeys(raw_urls + standard_urls))

        for raw_url in all_candidates[:10]:
            clean_url = raw_url.replace("hxxp://", "http://").replace("hxxps://", "https://").replace("[.]", ".")
            if not clean_url.startswith("http://") and not clean_url.startswith("https://"):
                clean_url = "http://" + clean_url

            parsed = urllib.parse.urlparse(clean_url)
            host = parsed.netloc.split(":")[0].lower()
            path = parsed.path.lower()

            url_flags = []
            risk_level = "LOW"

            is_https = clean_url.startswith("https://")
            if not is_https:
                url_flags.append("Insecure HTTP transport (plaintext, no TLS)")
                risk_level = "MEDIUM"

            is_ip = bool(re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', host))
            if is_ip:
                url_flags.append("Raw IPv4 address destination (bypasses domain registrar accountability)")
                risk_level = "HIGH"

            subdomain_parts = host.split(".")
            if len(subdomain_parts) >= 4 and not is_ip:
                url_flags.append(f"Excessive nested subdomains ({len(subdomain_parts) - 2} levels)")
                if risk_level != "HIGH":
                    risk_level = "MEDIUM"

            phish_keywords = ["login", "signin", "verify", "account", "banking", "secure", "update", "auth", "password", "wallet", "recover", "token"]
            matched_kws = [kw for kw in phish_keywords if kw in host or kw in path]
            if matched_kws:
                url_flags.append(f"Credential harvesting keywords: {', '.join(matched_kws[:3])}")
                if not is_https or is_ip or len(subdomain_parts) >= 4:
                    risk_level = "HIGH"
                elif risk_level != "HIGH":
                    risk_level = "MEDIUM"

            if "." in host and not is_ip:
                tld = host.split(".")[-1].lower()
                if tld in SUSPICIOUS_TLDS:
                    url_flags.append(f"High-risk destination TLD (.{tld})")
                    risk_level = "HIGH"

            if "%" in clean_url:
                url_flags.append("Hex-encoded characters (%xx) indicating potential destination masking")
                if risk_level != "HIGH":
                    risk_level = "MEDIUM"

            if len(clean_url) > 130:
                url_flags.append(f"Unusually long URL length ({len(clean_url)} chars)")

            if not url_flags:
                url_flags.append("Standard legitimate structural syntax (No heuristic anomalies)")

            self.extracted_urls.append(
                StaticUrlEvaluation(
                    url=raw_url,
                    domain=host,
                    is_https=is_https,
                    is_ip=is_ip,
                    risk_level=risk_level,
                    flags=url_flags
                )
            )

        high_risk_urls = [u for u in self.extracted_urls if u.risk_level == "HIGH"]
        if high_risk_urls:
            self.indicator_categories_triggered.add("malicious_urls")
            self.indicators.append(
                DetectedIndicatorItem(
                    category="Static Hyperlink",
                    severity="HIGH",
                    name="High-Risk Embedded Hyperlink",
                    explanation=f"Identified {len(high_risk_urls)} link(s) exhibiting high-risk static traits ({high_risk_urls[0].flags[0]}).",
                    evidence=high_risk_urls[0].url
                )
            )
        elif any(u.risk_level == "MEDIUM" for u in self.extracted_urls):
            medium_urls = [u for u in self.extracted_urls if u.risk_level == "MEDIUM"]
            self.indicator_categories_triggered.add("suspicious_urls")
            self.indicators.append(
                DetectedIndicatorItem(
                    category="Static Hyperlink",
                    severity="LOW",
                    name="Anomalous URL Architecture",
                    explanation="Embedded hyperlink uses unencrypted HTTP or complex subdomain routing. Evaluated in context.",
                    evidence=medium_urls[0].url if medium_urls else None
                )
            )

    def _analyze_attachments(self):
        """Perform non-destructive offline static analysis of declared/parsed attachments."""
        # Also extract attachment mentions from body if filename matches common patterns
        raw_body_files = re.findall(r'\b[a-zA-Z0-9_.-]+\.(?:pdf|docx?|xlsx?|zip|rar|exe|scr|vbs|js|iso|img|docm|xlsm)\b', self.body, re.IGNORECASE)
        # Avoid partial sub-extension matches (e.g. 'invoice.pdf' inside 'invoice.pdf.exe')
        all_detected = list(dict.fromkeys(self.supplied_attachments + raw_body_files))
        all_attachments = [
            fn for fn in all_detected
            if not any(other != fn and fn in other for other in all_detected)
        ]

        for filename in all_attachments[:6]:
            fn_lower = filename.lower().strip()
            parts = fn_lower.split(".")
            ext = parts[-1] if len(parts) > 1 else ""

            is_dangerous = False
            risk_level = "LOW"
            flags = []

            # Check double extensions (e.g. invoice.pdf.exe)
            if len(parts) >= 3 and parts[-1] in DANGEROUS_EXTENSIONS:
                is_dangerous = True
                risk_level = "HIGH"
                flags.append(f"Deceptive double extension detected (.{parts[-2]}.{parts[-1]})")
            elif ext in DANGEROUS_EXTENSIONS:
                is_dangerous = True
                risk_level = "HIGH"
                flags.append(f"High-risk executable script or binary extension (.{ext})")
            elif ext in ARCHIVE_EXTENSIONS:
                flags.append(f"Compressed archive container (.{ext}) - requires static unpack inspection")
                risk_level = "MEDIUM"
            else:
                flags.append(f"Standard non-executable document format (.{ext})")

            if is_dangerous:
                self.indicator_categories_triggered.add("dangerous_attachment")
                self.indicators.append(
                    DetectedIndicatorItem(
                        category="Attachment Risk",
                        severity="HIGH",
                        name="Weaponized Attachment Vector",
                        explanation=f"Attachment '{filename}' uses high-risk extension format ({flags[0]}) commonly used in zero-click or malware delivery campaigns.",
                        evidence=f"File: {filename} ({flags[0]})"
                    )
                )

            self.extracted_attachments.append(
                AttachmentEvaluation(
                    filename=filename,
                    extension=ext,
                    is_dangerous=is_dangerous,
                    risk_level=risk_level,
                    flags=flags
                )
            )

    def _analyze_brand_impersonation(self):
        sender_domain = self.sender_analysis.domain if self.sender_analysis else ""
        mentioned_brands = []

        for brand_name, valid_domains in TARGET_BRANDS.items():
            pattern = r'\b' + re.escape(brand_name.split()[0].lower()) + r'\b'
            if re.search(pattern, self.combined_text):
                mentioned_brands.append((brand_name, valid_domains))

        for brand_name, valid_domains in mentioned_brands:
            sender_matches = any(sender_domain.endswith(vd) for vd in valid_domains) if sender_domain else False

            url_mismatch = False
            for url_eval in self.extracted_urls:
                if not any(url_eval.domain.endswith(vd) for vd in valid_domains):
                    url_mismatch = True
                    break

            if not sender_matches or url_mismatch:
                self.indicator_categories_triggered.add("brand_impersonation")
                self.indicators.append(
                    DetectedIndicatorItem(
                        category="Brand Impersonation",
                        severity="HIGH",
                        name=f"Potential Brand Impersonation Indicator: {brand_name}",
                        explanation=(
                            f"Potential brand impersonation indicator: The message references '{brand_name}', "
                            f"but the sender domain '{sender_domain or 'unspecified'}' or destination links do not correspond to official {brand_name} infrastructure."
                        ),
                        evidence=f"Referenced Brand: '{brand_name}' | Sender Domain: '{sender_domain or 'none'}'"
                    )
                )
                break

    def _calculate_risk_and_verdict(self):
        """Calculates risk score (0-100) using multi-factor evidence convergence with false-positive suppression."""
        severity_counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for ind in self.indicators:
            severity_counts[ind.severity] += 1

        num_categories = len(self.indicator_categories_triggered)
        has_high_indicators = severity_counts["HIGH"] > 0

        # Base accumulation
        score = 0
        for ind in self.indicators:
            if ind.severity == "HIGH":
                score += 24
            elif ind.severity == "MEDIUM":
                score += 12
            elif ind.severity == "LOW":
                score += 5

        # ----------------------------------------------------
        # FALSE-POSITIVE PROTECTION RULES
        # ----------------------------------------------------
        # Rule 1: Zero indicators -> clean baseline floor
        if not self.indicators and (not self.sender_analysis or not self.sender_analysis.is_suspicious):
            self.risk_score = 6
            self.risk_level = "Low"
            self.verdict = "Clean"
            self.confidence = "High"
            self.primary_category = "Potentially Legitimate"
            self.detailed_verdict = (
                "No malicious signatures, deceptive URLs, dangerous attachments, or credential harvesting indicators were identified. "
                "The email exhibits standard legitimate communication structures."
            )
            return

        # Rule 2: Single isolated weak indicator (only LOW severity)
        if severity_counts["HIGH"] == 0 and severity_counts["MEDIUM"] == 0:
            self.risk_score = min(score, 22)
            self.risk_level = "Low"
            self.verdict = "Clean"
            self.confidence = "Moderate"
            self.primary_category = "Potentially Legitimate"
            self.detailed_verdict = (
                "Isolated minor cues were observed (e.g. promptness wording), but no supporting threat indicators exist. "
                "The message is assessed as clean under false-positive protection policies."
            )
            return

        # Rule 3: Single isolated MEDIUM indicator without corroborating categories
        if severity_counts["HIGH"] == 0 and num_categories == 1:
            self.risk_score = min(score, 38)
            self.risk_level = "Medium"
            self.verdict = "Suspicious"
            self.confidence = "Moderate"
            self.primary_category = "Suspicious Email"
            self.detailed_verdict = (
                "A solitary contextual anomaly was identified. Under false-positive protection guidelines, "
                "the email is treated with caution (Suspicious) rather than classified as malicious."
            )
            return

        # Rule 4: Single HIGH indicator without corroborating categories
        if severity_counts["HIGH"] == 1 and num_categories == 1:
            self.risk_score = min(score + 15, 58)
            self.risk_level = "Medium"
            self.verdict = "Suspicious"
            self.confidence = "Moderate"
            self.primary_category = self._determine_category()
            self.detailed_verdict = (
                "A potential high-severity indicator was flagged; however, lacking corroborating evidence "
                "(e.g. combined credential theft or malicious URL), the email is classified as Suspicious rather than Malicious."
            )
            return

        # Rule 5: Multi-factor convergence (2+ distinct categories, with at least one HIGH indicator)
        if num_categories >= 2 and has_high_indicators:
            convergence_boost = (num_categories - 1) * 8
            self.risk_score = min(score + convergence_boost + 15, 96)
            self.risk_level = "High"
            self.verdict = "Malicious"
            self.confidence = "High" if num_categories >= 3 else "Medium"
            self.primary_category = self._determine_category()
            self.detailed_verdict = (
                f"Multi-factor evidence convergence confirmed. The message combines {num_categories} distinct threat vectors "
                f"(including {severity_counts['HIGH']} high-severity indicators), establishing clear intent of {self.primary_category.lower()}."
            )
            return

        # Fallback multi-category without HIGH indicator -> Medium Risk
        self.risk_score = min(max(score, 32), 65)
        self.risk_level = "Medium"
        self.verdict = "Suspicious"
        self.confidence = "Medium"
        self.primary_category = self._determine_category()
        self.detailed_verdict = (
            f"Multiple contextual risk signals detected across {num_categories} categories. "
            "Defensive review is recommended prior to clicking links or fulfilling requests."
        )

    def _determine_category(self) -> str:
        ind_names = [i.name for i in self.indicators]
        if any("Attachment" in n for n in ind_names):
            return "Malware Delivery"
        elif any("Credential Solicitation" in n for n in ind_names):
            return "Credential Phishing"
        elif any("Brand Impersonation" in n for n in ind_names):
            return "Brand Impersonation"
        elif any("Financial Pressure" in n for n in ind_names):
            return "Financial Scam"
        elif any("Urgency" in n or "Coercive" in n for n in ind_names):
            return "Social Engineering"
        elif any("Hyperlink" in n for n in ind_names):
            return "Suspicious Email"
        elif self.risk_level in ["High", "Medium"]:
            return "Suspicious Email"
        return "Potentially Legitimate"

    def _generate_recommendations(self):
        if self.risk_level == "High":
            self.recommendations = [
                "🛑 Do not click any embedded hyperlinks or download attachments from this message.",
                "🔑 Do not enter credentials, passwords, or two-factor authentication codes.",
                "🛡️ Quarantine and delete this email from all recipient inboxes across the mail gateway.",
                "📡 Submit the sender domain and flagged link destinations to your SOC perimeter blocklist.",
                "🔄 If credentials were typed, immediately invalidate active sessions and execute an out-of-band password reset."
            ]
        elif self.risk_level == "Medium":
            self.recommendations = [
                "⚠️ Verify the sender's identity through an independent out-of-band communication channel.",
                "🔍 Statically inspect the destination domain of any links before opening.",
                "📩 Forward the raw message headers to your internal Security Operations Center (SOC) for domain age triage.",
                "🛡️ Never submit corporate credentials on external or unfamiliar web portals."
            ]
        else:
            self.recommendations = [
                "✅ Message appears consistent with standard corporate or personal correspondence.",
                "👁️ Maintain regular security awareness regarding unexpected payment modifications.",
                "🛡️ Ensure SPF, DKIM, and DMARC enforcement policies remain enabled at your email gateway."
            ]

def analyze_email_content(
    subject: str,
    sender: str,
    body: str,
    raw_headers: Optional[str] = None,
    attachments: Optional[List[str]] = None
) -> Dict[str, Any]:
    """Public entry point for defensive static email analysis with false-positive suppression."""
    engine = EmailAnalyzerEngine(
        subject=subject,
        sender=sender,
        body=body,
        raw_headers=raw_headers,
        attachments=attachments
    )
    return engine.run_analysis()
