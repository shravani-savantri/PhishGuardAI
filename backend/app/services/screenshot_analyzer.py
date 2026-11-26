import io
import re
import math
import urllib.parse
from datetime import datetime, timezone
from typing import List, Dict, Any, Tuple, Optional
from PIL import Image
import winocr

from app.schemas.email_analysis import StaticUrlEvaluation
from app.schemas.screenshot_analysis import (
    ImageMetadata,
    VisualIndicatorItem,
    VisualBrandSignature,
    ExtractedVisualText,
    ScreenshotAnalysisResponse,
)

# Common targeted brands, aliases, official domains, and strict detection regexes
TARGET_BRANDS_CONFIG: Dict[str, Dict[str, Any]] = {
    "State Bank of India (SBI)": {
        "aliases": ["State Bank of India", "SBI", "OnlineSBI"],
        "domains": ["onlinesbi.sbi", "sbi.co.in", "statebankofindia.com", "bank.sbi"],
        "regex": r"\b(state\s+([a-z]{3,6}\s+)?(of\s+)?india|online\s*s[bg][il1](\.sbi)?|sbi\.co\.in|\bsbi\b)\b",
    },
    "Bank of America": {
        "aliases": ["Bank of America", "BofA"],
        "domains": ["bankofamerica.com", "bofa.com"],
        "regex": r"\b(bank\s+of\s+america|\bbofa\b|bankofamerica\.com)\b",
    },
    "PayPal": {
        "aliases": ["PayPal"],
        "domains": ["paypal.com", "paypal-communication.com"],
        "regex": r"\bpaypal(\.com)?\b",
    },
    "Microsoft 365": {
        "aliases": ["Microsoft 365", "Microsoft", "Office 365", "Outlook", "Azure"],
        "domains": ["microsoft.com", "office.com", "live.com", "outlook.com", "azure.com", "office365.com", "microsoftonline.com"],
        "regex": r"\b(microsoft(\s*365)?|\bm365\b|office\s*365|outlook\.com|azure\.com)\b",
    },
    "Google": {
        "aliases": ["Google", "Gmail", "Google Workspace"],
        "domains": ["google.com", "gmail.com", "googlemail.com", "accounts.google.com"],
        "regex": r"\b(google(\s*workspace)?|\bgmail\b|googlemail)\b",
    },
    "Apple": {
        "aliases": ["Apple", "iCloud", "Apple ID"],
        "domains": ["apple.com", "icloud.com"],
        "regex": r"\b(apple\s+id|apple\s+inc|apple\s+security|icloud(\.com)?)\b",
    },
    "Amazon": {
        "aliases": ["Amazon", "AWS"],
        "domains": ["amazon.com", "aws.amazon.com"],
        "regex": r"\b(amazon(\.com)?|\baws\b|amazon\s+web\s+services)\b",
    },
    "Netflix": {
        "aliases": ["Netflix"],
        "domains": ["netflix.com"],
        "regex": r"\bnetflix(\.com)?\b",
    },
    "Chase": {
        "aliases": ["Chase", "JPMorgan Chase"],
        "domains": ["chase.com", "jpmorganchase.com"],
        "regex": r"\b(chase\s+bank|jpmorgan\s+chase|chase\.com)\b",
    },
    "Wells Fargo": {
        "aliases": ["Wells Fargo"],
        "domains": ["wellsfargo.com"],
        "regex": r"\bwells\s+fargo(\.com)?\b",
    },
    "MetaMask": {
        "aliases": ["MetaMask"],
        "domains": ["metamask.io"],
        "regex": r"\bmetamask(\.io)?\b",
    },
    "Coinbase": {
        "aliases": ["Coinbase"],
        "domains": ["coinbase.com"],
        "regex": r"\bcoinbase(\.com)?\b",
    },
}

# Backward compatibility mapping
TARGET_BRANDS: Dict[str, List[str]] = {k: v["domains"] for k, v in TARGET_BRANDS_CONFIG.items()}

# Common two-part ccTLDs to prevent false subdomain nesting and incorrect domain parsing
COMMON_TWO_PART_TLDS = {
    "co.in", "gov.in", "net.in", "org.in", "edu.in", "res.in", "ac.in",
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.jp", "ne.jp", "ac.jp", "go.jp",
    "com.br", "net.br", "org.br",
    "com.sg", "edu.sg", "gov.sg",
    "co.nz", "net.nz", "org.nz",
}

def extract_registered_domain_and_subdomains(host: str) -> Tuple[str, List[str]]:
    """Conservatively extract effective registered domain and subdomain labels without remote network queries."""
    labels = [p for p in host.lower().split(".") if p]
    if len(labels) <= 1:
        return host, []

    for two_part in COMMON_TWO_PART_TLDS:
        suffix_parts = two_part.split(".")
        if len(labels) >= len(suffix_parts) + 1:
            if labels[-len(suffix_parts):] == suffix_parts:
                registered_domain = ".".join(labels[-(len(suffix_parts) + 1):])
                subdomains = labels[:-(len(suffix_parts) + 1)]
                return registered_domain, subdomains

    registered_domain = ".".join(labels[-2:])
    subdomains = labels[:-2]
    return registered_domain, subdomains

def extract_url_candidates(text: str) -> List[Tuple[str, str, bool, bool]]:
    """Extract and normalize candidate URLs from optical text without making network requests.
    Returns list of (raw_url, clean_url, has_explicit_http, has_explicit_https).
    """
    pattern = (
        r'(?:https?://|hxxps?://|[a-zA-Z0-9.-]+\[\.\][a-zA-Z0-9.-]+)[^\s<>"\'()]+|'
        r'(?:www\.[a-zA-Z0-9.-]+(?:\.[a-zA-Z]{2,})[^\s<>"\'()]*)|'
        r'\b(?:[a-zA-Z0-9-]+\.(?:com|org|net|in|co\.in|gov\.in|sbi|xyz|top|site|info|online|io|app|live|work|buzz|club)(?:/[^\s<>"\'()]*)?)\b|'
        r'\b(?:\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?::\d+)?(?:/[^\s<>"\'()]*)?)\b'
    )
    raw_matches = re.findall(pattern, text, re.IGNORECASE)
    seen = set()
    results = []
    for raw in raw_matches:
        if raw in seen:
            continue
        seen.add(raw)

        raw_url = raw
        # Safely normalize trailing OCR noise (periods, commas, colons, brackets at sentence ends)
        clean = raw_url.rstrip(".,;:!?>)]'\"")

        lower_clean = clean.lower()
        has_explicit_http = lower_clean.startswith("http://") or lower_clean.startswith("hxxp://")
        has_explicit_https = lower_clean.startswith("https://") or lower_clean.startswith("hxxps://")

        # Defang normalization
        clean = clean.replace("hxxps://", "https://").replace("hxxp://", "http://")
        clean = clean.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")

        results.append((raw_url, clean, has_explicit_http, has_explicit_https))
    return results[:8]

# High-risk TLDs commonly seen in throwaway phishing infrastructure
SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "buzz", "work", "rest", "country", "stream",
    "bid", "link", "cfd", "sbs", "monster", "fit", "gq", "ml", "cf", "tk"
}

# Supported image format signatures
MAGIC_SIGNATURES = {
    "PNG": b"\x89PNG\r\n\x1a\n",
    "JPEG": b"\xff\xd8\xff",
    "WEBP": b"RIFF",
}

MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024  # 10 MB

def validate_and_decode_image(file_bytes: bytes, filename: str) -> Tuple[Image.Image, ImageMetadata]:
    """Validate image container magic bytes, file size, dimensions, and decode safely in-memory."""
    if not file_bytes:
        raise ValueError("Uploaded file is empty (0 bytes). Please provide a valid screenshot.")

    file_size = len(file_bytes)
    if file_size > MAX_FILE_SIZE_BYTES:
        raise ValueError(f"File size ({file_size / (1024*1024):.2f} MB) exceeds maximum allowed limit of 10 MB.")

    # Validate Magic Bytes
    detected_format = None
    if file_bytes.startswith(MAGIC_SIGNATURES["PNG"]):
        detected_format = "PNG"
    elif file_bytes.startswith(MAGIC_SIGNATURES["JPEG"]):
        detected_format = "JPEG"
    elif file_bytes.startswith(b"RIFF") and len(file_bytes) >= 12 and file_bytes[8:12] == b"WEBP":
        detected_format = "WEBP"

    # Detect dangerous executable headers
    if file_bytes.startswith(b"MZ") or file_bytes.startswith(b"\x7fELF"):
        raise ValueError("Security violation: Binary executable uploaded disguised as an image file. Rejected.")

    if not detected_format:
        raise ValueError(
            "Unsupported or invalid image format. PhishGuard accepts PNG, JPEG, and WEBP image files only."
        )

    # Safe PIL in-memory decode
    try:
        image = Image.open(io.BytesIO(file_bytes))
        image.load()  # Force load pixel data to ensure file is not truncated or corrupted
    except Exception as e:
        raise ValueError(f"Corrupted or malformed image container: Unable to decode pixel data ({str(e)}).")

    width, height = image.size
    if width < 50 or height < 50:
        raise ValueError(f"Image dimensions ({width}x{height}) are too small for optical analysis. Minimum is 50x50.")
    if width > 8000 or height > 8000:
        raise ValueError(f"Image dimensions ({width}x{height}) exceed maximum allowed dimensions of 8000x8000 pixels.")

    # Compute aspect ratio string
    gcd = math.gcd(width, height)
    aspect_ratio = f"{width // gcd}:{height // gcd}" if gcd > 0 else f"{width}:{height}"
    file_size_kb = round(file_size / 1024, 2)

    metadata = ImageMetadata(
        width=width,
        height=height,
        format=detected_format,
        file_size_kb=file_size_kb,
        aspect_ratio=aspect_ratio,
    )

    return image, metadata

class ScreenshotAnalyzerEngine:
    """Defensive Optical Screenshot Phishing Analyzer.
    
    Extracts visible text via Windows native OCR, evaluates static URL and visual indicators,
    detects brand impersonation heuristics, and computes a transparent 0-100 risk score
    with false-positive protection. Never visits external URLs or executes uploaded content.
    """

    def __init__(
        self,
        image: Image.Image,
        metadata: ImageMetadata,
        filename: str,
        suspected_brand: Optional[str] = None,
        source_url: Optional[str] = None,
    ):
        self.image = image
        self.metadata = metadata
        self.filename = filename
        self.suspected_brand = suspected_brand.strip() if suspected_brand and suspected_brand != "Auto-Detect" else None
        self.source_url = source_url.strip() if source_url else ""

        self.extracted_text = ""
        self.ocr_confidence = "High"
        self.ocr_engine_name = "Windows.Media.Ocr (Native)"

        self.indicators: List[VisualIndicatorItem] = []
        self.observed_urls: List[StaticUrlEvaluation] = []
        self.indicator_categories = set()

        self.detected_brand: Optional[str] = None
        self.is_brand_impersonation = False
        self.brand_target_domains: List[str] = []
        self.brand_clues: List[str] = []

        self.risk_score = 0
        self.risk_level = "Low"
        self.threat_category = "Potentially Legitimate"
        self.confidence = "Moderate"
        self.verdict = "Clean"
        self.detailed_verdict = ""
        self.recommendations: List[str] = []
        self.limitations: List[str] = []

    async def execute_analysis(self) -> Dict[str, Any]:
        # 1. Perform Genuine Windows Native OCR
        await self._perform_ocr()

        # 2. Extract and evaluate visible URLs (offline static only)
        self._analyze_visible_urls()

        # 3. Detect visual brand signatures and potential impersonation
        self._analyze_brand_signatures()

        # 4. Detect visible credential harvesting elements
        self._analyze_credential_prompts()

        # 5. Detect visual urgency and intimidation language
        self._analyze_urgency_cues()

        # 6. Detect canvas address bar illusions and UI deception tricks
        self._analyze_canvas_deception()

        # 7. Compute deterministic 0-100 risk score with false-positive suppression
        self._calculate_risk_and_verdict()

        # 8. Compile defensive limitations and recommendations
        self._compile_limitations_and_recommendations()

        words = self.extracted_text.split()
        extracted_text_obj = ExtractedVisualText(
            raw_text=self.extracted_text,
            word_count=len(words),
            ocr_engine_used=self.ocr_engine_name,
            ocr_confidence=self.ocr_confidence,
            observed_urls=[u.url for u in self.observed_urls],
        )

        brand_obj = VisualBrandSignature(
            detected_brand=self.detected_brand,
            is_impersonation_suspected=self.is_brand_impersonation,
            target_domains=self.brand_target_domains,
            visual_clues=self.brand_clues,
            disclaimer="Visual observation only; cannot authenticate domain registration or server hosting.",
        )

        return {
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "threat_category": self.threat_category,
            "confidence": self.confidence,
            "verdict": self.verdict,
            "detailed_verdict": self.detailed_verdict,
            "image_metadata": self.metadata,
            "extracted_text": extracted_text_obj,
            "brand_analysis": brand_obj,
            "visual_indicators": self.indicators,
            "observed_urls": self.observed_urls,
            "limitations": self.limitations,
            "recommendations": self.recommendations,
        }

    async def _perform_ocr(self):
        """Extract visible text using native Windows OCR engine."""
        try:
            # winocr converts PIL image into Windows.Graphics.Imaging.SoftwareBitmap in memory
            result = await winocr.recognize_pil(self.image, "en-US")
            self.extracted_text = result.text.strip() if result and result.text else ""
            if not self.extracted_text:
                self.ocr_confidence = "Low"
        except Exception as ocr_err:
            # Fall back to user profile language or report OCR failure
            try:
                result = await winocr.recognize_pil(self.image)
                self.extracted_text = result.text.strip() if result and result.text else ""
            except Exception as fallback_err:
                raise RuntimeError(
                    f"Windows native OCR engine failure: Unable to process image text ({str(fallback_err)})."
                )

    def _analyze_visible_urls(self):
        """Extract URLs visible in OCR text and evaluate offline statically.
        
        Strictly offline: never makes network requests or resolves hostnames.
        Preserves raw extracted text, normalizes OCR artifacts safely, avoids assuming HTTP
        for bare domains, and correctly handles multi-part ccTLDs.
        """
        combined_sources = f"{self.extracted_text}\n{self.source_url}"
        candidates = extract_url_candidates(combined_sources)

        for raw_url, clean_url, has_explicit_http, has_explicit_https in candidates:
            # Parse scheme and host cleanly
            if has_explicit_http or has_explicit_https:
                parsed = urllib.parse.urlparse(clean_url)
            else:
                parsed = urllib.parse.urlparse(f"http://{clean_url}")

            host = parsed.netloc.split(":")[0].lower() if parsed.netloc else parsed.path.split("/")[0].split(":")[0].lower()
            path = parsed.path.lower() if parsed.netloc else ("/" + "/".join(parsed.path.split("/")[1:]) if "/" in parsed.path else "")

            url_flags = []
            risk_level = "LOW"
            is_ip = bool(re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', host))

            # 1. Scheme Analysis: Do not infer HTTP transport from bare domains
            if has_explicit_http:
                is_https = False
                url_flags.append("Explicit insecure HTTP transport visible in capture (plaintext communication)")
                risk_level = "MEDIUM"
            elif has_explicit_https:
                is_https = True
                url_flags.append("Explicit HTTPS protocol visible in capture")
            else:
                is_https = False
                url_flags.append("Unstated transport protocol (bare domain/host observed; encryption scheme is inconclusive from static image)")

            # 2. Host, IP, and Subdomain Analysis
            if is_ip:
                url_flags.append("Raw IPv4 destination (bypasses domain registrar verification)")
                risk_level = "HIGH"
            else:
                registered_domain, subdomains = extract_registered_domain_and_subdomains(host)
                # Only flag if there are 3+ actual subdomains above the effective registered domain
                if len(subdomains) >= 3:
                    url_flags.append(f"Excessive nested subdomains ({len(subdomains)} levels above registered domain: {'.'.join(subdomains)})")
                    if risk_level != "HIGH":
                        risk_level = "MEDIUM"

            # 3. Phishing Keyword Analysis
            phish_keywords = ["login", "signin", "verify", "account", "banking", "secure", "auth", "token", "password", "wallet", "kyc"]
            matched_kws = [kw for kw in phish_keywords if kw in host or kw in path]
            if matched_kws:
                url_flags.append(f"Credential harvesting keywords: {', '.join(matched_kws[:3])}")
                if is_ip or (not is_ip and any(tld in host for tld in SUSPICIOUS_TLDS)) or has_explicit_http:
                    risk_level = "HIGH"
                elif risk_level != "HIGH":
                    risk_level = "MEDIUM"

            # 4. Top-Level Domain (TLD) Analysis
            if "." in host and not is_ip:
                tld = host.split(".")[-1].lower()
                if tld in SUSPICIOUS_TLDS:
                    url_flags.append(f"High-risk top-level domain (.{tld})")
                    risk_level = "HIGH"

            # 5. Inconclusive syntax handling
            if not is_ip and ("." not in host or len(host.split(".")[-1]) < 2):
                url_flags.append("Inconclusive URL parsing (potential optical character misrecognition or incomplete fragment)")

            if not url_flags:
                url_flags.append("Standard legitimate structural syntax (No heuristic anomalies)")

            self.observed_urls.append(
                StaticUrlEvaluation(
                    url=raw_url,
                    domain=host,
                    is_https=is_https,
                    is_ip=is_ip,
                    risk_level=risk_level,
                    flags=url_flags,
                )
            )

        high_risk_urls = [u for u in self.observed_urls if u.risk_level == "HIGH"]
        if high_risk_urls:
            self.indicator_categories.add("malicious_urls")
            self.indicators.append(
                VisualIndicatorItem(
                    category="Static Hyperlink",
                    severity="HIGH",
                    name="High-Risk Destination URL Observed",
                    explanation=f"Visible URL '{high_risk_urls[0].url}' exhibits high-risk infrastructure signals ({high_risk_urls[0].flags[0]}).",
                    evidence=high_risk_urls[0].url,
                    confidence_score=0.95,
                )
            )

    def _analyze_brand_signatures(self):
        """Identify potential brand references in OCR text and check for domain/context mismatch.
        
        Requires strong supporting evidence before assigning brand identity. Never matches
        generic words like 'bank'. If ambiguous, assigns 'Unverified Brand' or 'Unknown' and
        keeps brand-mismatch findings strictly separated from confirmed brand identity.
        """
        text_lower = self.extracted_text.lower()
        matched_brand = None
        matched_config = None

        # 1. Check user-provided suspected brand first
        if self.suspected_brand and self.suspected_brand != "Auto-Detect":
            for b_name, cfg in TARGET_BRANDS_CONFIG.items():
                if (b_name.lower() in self.suspected_brand.lower() or 
                    self.suspected_brand.lower() in b_name.lower() or
                    any(a.lower() in self.suspected_brand.lower() for a in cfg["aliases"])):
                    matched_brand = b_name
                    matched_config = cfg
                    break

        # 2. Search OCR text using strict brand patterns
        if not matched_brand:
            detected_candidates = []
            for b_name, cfg in TARGET_BRANDS_CONFIG.items():
                pattern = cfg["regex"]
                m = re.search(pattern, text_lower)
                if m:
                    detected_candidates.append((len(m.group(0)), b_name, cfg, m.group(0)))

            if detected_candidates:
                # Prioritize most specific match (e.g. 'State Bank of India' > 'sbi')
                detected_candidates.sort(key=lambda x: x[0], reverse=True)
                matched_brand = detected_candidates[0][1]
                matched_config = detected_candidates[0][2]

        if matched_brand and matched_config:
            self.detected_brand = matched_brand
            self.brand_target_domains = matched_config["domains"]
            self.brand_clues.append(f"Confirmed textual signature for '{matched_brand}' observed in optical capture.")

            # Check observed URLs for domain mismatch
            mismatch_detected = False
            mismatch_evidence = ""

            domains_to_check = [u.domain for u in self.observed_urls if u.domain]
            if self.source_url:
                parsed_src = urllib.parse.urlparse(self.source_url if "://" in self.source_url else f"http://{self.source_url}")
                if parsed_src.netloc:
                    domains_to_check.append(parsed_src.netloc.split(":")[0].lower())

            for domain in domains_to_check:
                is_legit = any(
                    domain == vd or domain.endswith("." + vd)
                    for vd in matched_config["domains"]
                )
                if not is_legit:
                    mismatch_detected = True
                    mismatch_evidence = f"Rendered brand '{matched_brand}' vs observed destination '{domain}'"
                    break

            if mismatch_detected:
                self.is_brand_impersonation = True
                self.indicator_categories.add("brand_impersonation")
                self.indicators.append(
                    VisualIndicatorItem(
                        category="Deceptive Branding",
                        severity="HIGH",
                        name=f"Potential Visual Brand Impersonation Indicator: {matched_brand}",
                        explanation=(
                            f"Potential brand impersonation: Visual text visibly references '{matched_brand}', "
                            f"but the associated destination domain does not correspond to official {matched_brand} infrastructure."
                        ),
                        evidence=mismatch_evidence,
                        confidence_score=0.92,
                    )
                )
            elif domains_to_check:
                self.brand_clues.append(f"Observed destination domain(s) align with official {matched_brand} infrastructure.")
        else:
            # Check if generic banking / portal terms appear without a confirmed brand
            generic_terms = re.findall(r"\b(bank|banking|net\s*banking|portal|online\s*service)\b", text_lower)
            if generic_terms:
                self.detected_brand = "Unverified Brand"
                self.is_brand_impersonation = False
                self.brand_target_domains = []
                self.brand_clues.append("Generic portal terminology detected without verifiable corporate brand signatures.")
            else:
                self.detected_brand = "Unknown"
                self.is_brand_impersonation = False
                self.brand_target_domains = []
                self.brand_clues.append("No corporate brand indicators observed in optical capture.")

    def _analyze_credential_prompts(self):
        """Detect visible authentication, password, and identity verification challenges.
        
        Distinguishes directly observed OCR text from inferred input fields. Does not
        claim that password fields are present unless explicitly evidenced in the text.
        """
        text_lower = self.extracted_text.lower()

        # 1. Direct Password / PIN Request (with OCR noise tolerance for 'pasword')
        pw_pattern = r"\b(enter|type|provide|submit|input|confirm|verify)\b[^\n.]{0,30}\b(pass?words?|pass?codes?|pins?|credentials?)\b|\b(pass?words?|pass?codes?|pins?)\s*:\s*"
        m_pw = re.search(pw_pattern, text_lower)
        if m_pw:
            self.indicator_categories.add("credential_prompt")
            self.indicators.append(
                VisualIndicatorItem(
                    category="Credential Prompt",
                    severity="HIGH",
                    name="Observed Text Solicits Password / PIN",
                    explanation="Observed optical text explicitly requests a password, passcode, or PIN. (Note: Static OCR detects rendered text; physical HTML input field elements cannot be confirmed from static pixels alone.)",
                    evidence=m_pw.group(0),
                    confidence_score=0.92,
                )
            )
            return

        # 2. Direct 2FA / OTP Verification Challenge
        otp_pattern = r"\b(enter|type|provide|submit)\s+(your\s+)?(otp|one-time\s+pass(code|word)|two-factor|2fa|verification\s+code|security\s+code)\b|\b(one-time\s+passcode|security\s+code)\s*:\s*"
        m_otp = re.search(otp_pattern, text_lower)
        if m_otp:
            self.indicator_categories.add("credential_prompt")
            self.indicators.append(
                VisualIndicatorItem(
                    category="Credential Prompt",
                    severity="HIGH",
                    name="Observed Two-Factor / OTP Verification Challenge",
                    explanation="Observed optical text directly requests a one-time passcode (OTP) or authentication security code.",
                    evidence=m_otp.group(0),
                    confidence_score=0.90,
                )
            )
            return

        # 3. Cryptocurrency Seed Phrase Request
        seed_pattern = r"\b(secret\s+recovery\s+phrase|seed\s+phrase|private\s+key)\b"
        m_seed = re.search(seed_pattern, text_lower)
        if m_seed:
            self.indicator_categories.add("credential_prompt")
            self.indicators.append(
                VisualIndicatorItem(
                    category="Credential Prompt",
                    severity="HIGH",
                    name="Observed Cryptocurrency Seed Phrase Request",
                    explanation="Observed optical text explicitly requests secret recovery phrase or private key words.",
                    evidence=m_seed.group(0),
                    confidence_score=0.95,
                )
            )
            return

        # 4. User Identifier / Account Number
        user_pattern = r"\b(enter|type|provide|submit)\s+(your\s+)?(user\s*id|username|customer\s*id|account\s*number)\b|\b(user\s*id|customer\s*id|username)\s*:\s*"
        m_user = re.search(user_pattern, text_lower)
        if m_user:
            self.indicator_categories.add("credential_prompt")
            self.indicators.append(
                VisualIndicatorItem(
                    category="Credential Prompt",
                    severity="MEDIUM",
                    name="Observed User Identifier Prompt",
                    explanation="Observed optical text solicits a username, User ID, or customer account identifier.",
                    evidence=m_user.group(0),
                    confidence_score=0.85,
                )
            )
            return

        # 5. Generic Sign-In / Login Call-to-Action (MEDIUM, not HIGH)
        cta_pattern = r"\b(sign\s+in|log\s+in|login)\s+to\s+(continue|your\s+account|access)\b"
        m_cta = re.search(cta_pattern, text_lower)
        if m_cta:
            self.indicator_categories.add("credential_prompt")
            self.indicators.append(
                VisualIndicatorItem(
                    category="Credential Prompt",
                    severity="MEDIUM",
                    name="Generic Authentication Sign-In Reference",
                    explanation="Observed optical text includes general authentication phrasing ('sign in to access'). This reflects contextual phrasing rather than confirmed credential harvesting fields.",
                    evidence=m_cta.group(0),
                    confidence_score=0.75,
                )
            )
            return

    def _analyze_urgency_cues(self):
        """Detect visual psychological urgency, countdown constraints, and threat tactics."""
        text_lower = self.extracted_text.lower()
        urgency_patterns = [
            (r"\b(account|access|service|card|profile)\s+(suspended|locked|disabled|terminated|restricted|blocked)\b", "Account Suspension / Restriction Alert"),
            (r"\b(immediate|urgent)\s+(action|verification|attention)\s+required\b", "Immediate Action Requirement"),
            (r"\bfinal\s+warning\b", "Final Warning Coercion"),
            (r"\bwithin\s+(24|48|12|1|2|3)\s*(hours?|hrs?|mins?|minutes?)\b", "Artificial Countdown Constraint"),
            (r"\bunauthorized\s+(access|sign-in|activity|transaction)\s+detected\b", "Fabricated Intrusion / Transaction Warning"),
            (r"\bmandatory\s+(update|verification|upgrade|kyc)\b", "Mandatory Verification Pretext"),
        ]

        for pattern, name in urgency_patterns:
            m = re.search(pattern, text_lower)
            if m:
                self.indicator_categories.add("urgency_language")
                self.indicators.append(
                    VisualIndicatorItem(
                        category="Urgency Language",
                        severity="HIGH",
                        name=f"Observed Psychological Pressure Cue: {name}",
                        explanation=f"Observed text directly conveys psychological pressure tactics ('{name}') frequently employed in social engineering lures.",
                        evidence=m.group(0),
                        confidence_score=0.88,
                    )
                )
                break

    def _analyze_canvas_deception(self):
        """Detect simulated browser address bar tricks and fake security seals."""
        text_lower = self.extracted_text.lower()

        # Canvas Address Bar Trick: Only flag if explicit http:// protocol was directly rendered in text
        m = re.search(r'\b(http://[a-zA-Z0-9.-]+)\b', self.extracted_text)
        if m:
            self.indicator_categories.add("address_bar_deception")
            self.indicators.append(
                VisualIndicatorItem(
                    category="Address Bar Illusion",
                    severity="HIGH",
                    name="Insecure Plaintext Protocol (http://) Observed in Text",
                    explanation="Observed optical text renders an unencrypted 'http://' address string, reflecting plaintext transport.",
                    evidence=m.group(0),
                    confidence_score=0.85,
                )
            )

        # Deceptive security seals commonly copied into phishing kits
        seal_patterns = [
            r"\b(secured\s+by\s+norton|verified\s+by\s+visa|mcafee\s+secure|truste\s+certified)\b"
        ]
        for p in seal_patterns:
            sm = re.search(p, text_lower)
            if sm:
                self.indicator_categories.add("layout_deception")
                self.indicators.append(
                    VisualIndicatorItem(
                        category="Visual Layout",
                        severity="MEDIUM",
                        name="Synthetic Trust Badge Wording Detected",
                        explanation=f"Observed static security badge terminology ('{sm.group(0)}') commonly replicated in spoofed web modals to manufacture false trust.",
                        evidence=sm.group(0),
                        confidence_score=0.80,
                    )
                )
                break

    def _calculate_risk_and_verdict(self):
        """Compute transparent 0-100 risk score with false-positive suppression rules."""
        severity_counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for ind in self.indicators:
            severity_counts[ind.severity] += 1

        num_categories = len(self.indicator_categories)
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

        # Rule 1: Zero indicators -> clean baseline floor
        if not self.indicators:
            self.risk_score = 8
            self.risk_level = "Low"
            self.verdict = "Clean"
            self.confidence = "High"
            self.threat_category = "Potentially Legitimate"
            self.detailed_verdict = (
                "Optical character recognition and visual inspection detected no deceptive branding, "
                "spoofed credential prompts, or high-risk destination links. The image appears consistent with benign interface design."
            )
            return

        # Rule 2: Single isolated weak indicator (only LOW severity)
        if severity_counts["HIGH"] == 0 and severity_counts["MEDIUM"] == 0:
            self.risk_score = min(score, 22)
            self.risk_level = "Low"
            self.verdict = "Clean"
            self.confidence = "Moderate"
            self.threat_category = "Potentially Legitimate"
            self.detailed_verdict = (
                "Isolated minor visual cues observed, but no corroborating credential harvesting or brand spoofing indicators exist. "
                "Assessed as clean under false-positive protection policies."
            )
            return

        # Rule 3: Single isolated MEDIUM indicator
        if severity_counts["HIGH"] == 0 and num_categories == 1:
            self.risk_score = min(score, 38)
            self.risk_level = "Medium"
            self.verdict = "Suspicious"
            self.confidence = "Moderate"
            self.threat_category = "Suspicious Visual Capture"
            self.detailed_verdict = (
                "An anomalous visual cue (e.g. static trust badge) was identified. "
                "Classified as Suspicious for defensive triage rather than malicious."
            )
            return

        # Rule 4: Multi-factor convergence (2+ distinct threat categories with at least one HIGH indicator)
        if num_categories >= 2 and has_high_indicators:
            convergence_boost = (num_categories - 1) * 8
            self.risk_score = min(score + convergence_boost + 15, 95)
            self.risk_level = "High"
            self.verdict = "Malicious"
            self.confidence = "High" if num_categories >= 3 else "Medium"
            self.threat_category = self._determine_category()
            self.detailed_verdict = (
                f"Multi-factor visual evidence convergence confirmed. The capture combines {num_categories} distinct visual threat vectors "
                f"(including {severity_counts['HIGH']} high-severity cues), exhibiting clear characteristics of {self.threat_category.lower()}."
            )
            return

        # Fallback multi-category without HIGH indicator -> Medium Risk
        self.risk_score = min(max(score, 32), 65)
        self.risk_level = "Medium"
        self.verdict = "Suspicious"
        self.confidence = "Medium"
        self.threat_category = self._determine_category()
        self.detailed_verdict = (
            f"Multiple contextual risk signals detected across {num_categories} visual categories. "
            "Manual security verification is recommended prior to trusting this portal."
        )

    def _determine_category(self) -> str:
        if self.is_brand_impersonation:
            return "Visual Brand Spoofing"
        elif "credential_prompt" in self.indicator_categories:
            return "Credential Harvesting Modal"
        elif "malicious_urls" in self.indicator_categories:
            return "Phishing Portal Capture"
        elif "urgency_language" in self.indicator_categories:
            return "Social Engineering Modal"
        return "Suspicious Visual Capture"

    def _compile_limitations_and_recommendations(self):
        self.limitations = [
            "🛡️ Optical character recognition (OCR) evaluates visual layout and rendered text elements only.",
            "🔒 Visual analysis cannot authenticate SSL/TLS certificates, remote hosting infrastructure, or DNS authority.",
            "👁️ Never enter passwords, two-factor codes, or personal data based on visual interface appearance alone.",
            "⚠️ High-resolution adversary templates can closely mimic legitimate portals; out-of-band verification is essential."
        ]

        if self.risk_level == "High":
            self.recommendations = [
                "🛑 Do not enter credentials, usernames, or authentication tokens into this interface.",
                "🚫 Do not visit or click destination links shown in the screenshot.",
                "🔍 Manually inspect the actual top-level domain in your authentic browser address bar.",
                "🛡️ Submit the origin URL and screenshot pattern to your organization's SOC perimeter blocklist.",
                "🔄 If credentials were submitted on this portal, immediately perform an out-of-band password revocation."
            ]
        elif self.risk_level == "Medium":
            self.recommendations = [
                "⚠️ Verify the genuine portal URL via an official bookmark or separate search before logging in.",
                "🔍 Check for HTTPS and valid certificate issuance in an authentic browser window.",
                "📩 Forward the screenshot to your security team for domain age and hosting infrastructure triage."
            ]
        else:
            self.recommendations = [
                "✅ Visual content appears consistent with standard application or corporate intranet design.",
                "👁️ Always verify the browser address bar matches the intended corporate domain.",
                "🛡️ Ensure browser anti-phishing protections and multi-factor authentication remain enabled."
            ]

async def analyze_screenshot_content(
    file_bytes: bytes,
    filename: str,
    suspected_brand: Optional[str] = None,
    source_url: Optional[str] = None,
) -> Dict[str, Any]:
    """Public entry point for defensive optical screenshot phishing analysis."""
    image, metadata = validate_and_decode_image(file_bytes, filename)
    engine = ScreenshotAnalyzerEngine(
        image=image,
        metadata=metadata,
        filename=filename,
        suspected_brand=suspected_brand,
        source_url=source_url,
    )
    return await engine.execute_analysis()
