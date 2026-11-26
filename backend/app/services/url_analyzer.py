import re
import urllib.parse
import ipaddress
import unicodedata
from typing import List, Dict, Any, Tuple, Optional

from app.schemas.url_analysis import (
    UrlIndicatorItem,
    DomainDetails,
    ProtocolDetails,
    UrlStructureDetails,
)

# Common targeted brands and official legitimate domains
PROTECTED_BRANDS: Dict[str, Dict[str, Any]] = {
    "PayPal": {
        "domains": ["paypal.com", "paypal-communication.com"],
        "base_names": ["paypal"],
    },
    "Microsoft": {
        "domains": ["microsoft.com", "office.com", "live.com", "outlook.com", "azure.com", "microsoftonline.com", "office365.com"],
        "base_names": ["microsoft", "office365", "outlook", "azure"],
    },
    "Google": {
        "domains": ["google.com", "gmail.com", "googlemail.com", "youtube.com"],
        "base_names": ["google", "gmail"],
    },
    "Apple": {
        "domains": ["apple.com", "icloud.com"],
        "base_names": ["apple", "icloud", "appleid"],
    },
    "Amazon": {
        "domains": ["amazon.com", "aws.amazon.com"],
        "base_names": ["amazon"],
    },
    "Netflix": {
        "domains": ["netflix.com"],
        "base_names": ["netflix"],
    },
    "Meta / Facebook": {
        "domains": ["facebook.com", "fb.com", "instagram.com", "whatsapp.com", "meta.com"],
        "base_names": ["facebook", "instagram", "whatsapp"],
    },
    "Bank of America": {
        "domains": ["bankofamerica.com", "bofa.com"],
        "base_names": ["bankofamerica", "bofa"],
    },
    "Chase": {
        "domains": ["chase.com", "jpmorganchase.com"],
        "base_names": ["chase", "jpmorgan"],
    },
    "Wells Fargo": {
        "domains": ["wellsfargo.com"],
        "base_names": ["wellsfargo"],
    },
    "State Bank of India (SBI)": {
        "domains": ["onlinesbi.sbi", "sbi.co.in", "statebankofindia.com", "bank.sbi"],
        "base_names": ["onlinesbi", "statebankofindia"],
    },
    "MetaMask": {
        "domains": ["metamask.io"],
        "base_names": ["metamask"],
    },
    "Coinbase": {
        "domains": ["coinbase.com"],
        "base_names": ["coinbase"],
    },
    "GitHub": {
        "domains": ["github.com", "github.io"],
        "base_names": ["github"],
    },
    "LinkedIn": {
        "domains": ["linkedin.com"],
        "base_names": ["linkedin"],
    },
}

# Known URL shortener services that obfuscate final destination
KNOWN_URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "buff.ly", "ow.ly", "rb.gy",
    "cutt.ly", "goo.gl", "shorte.st", "trib.al", "v.gd", "qr.ae", "shorturl.at",
    "tiny.cc", "rebrand.ly", "bl.ink", "clck.ru", "s.id"
}

# High-risk / disposable TLDs frequently seen in phishing kits
SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "buzz", "work", "rest", "country", "stream",
    "bid", "link", "cfd", "sbs", "monster", "fit", "gq", "ml", "cf", "tk",
    "casa", "cam", "bar", "icu", "shop", "vip", "download", "racing"
}

# Common multi-part ccTLDs to avoid misidentifying second-level domain as a subdomain
COMMON_TWO_PART_TLDS = {
    "co.in", "gov.in", "net.in", "org.in", "edu.in", "res.in", "ac.in",
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "ltd.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.jp", "ne.jp", "ac.jp", "go.jp",
    "com.br", "net.br", "org.br",
    "com.sg", "edu.sg", "gov.sg",
    "co.nz", "net.nz", "org.nz",
    "com.mx", "gob.mx", "edu.mx",
    "com.tr", "gov.tr", "edu.tr",
    "co.za", "org.za", "gov.za",
}

# Suspicious high-value phishing keywords
SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "verification", "account", "banking",
    "secure", "security", "update", "auth", "authenticate", "password",
    "passcode", "wallet", "recover", "recovery", "token", "kyc", "billing",
    "confirm", "confirmation", "credential", "restore", "unlock", "support",
    "validate", "validation", "identity", "portal", "invoice", "payment"
]

def levenshtein_distance(s1: str, s2: str) -> int:
    """Compute the Levenshtein distance between two strings."""
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)

    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row

    return previous_row[-1]

def extract_registered_domain(host: str) -> Tuple[str, List[str], str]:
    """Extract registered domain (eTLD+1), subdomain labels, and TLD.
    
    Handles multi-part ccTLDs (e.g. .co.in, .co.uk) offline without remote PSL queries.
    """
    labels = [p for p in host.lower().split(".") if p]
    if len(labels) <= 1:
        return host, [], ""

    # Check against known two-part ccTLDs
    for two_part in COMMON_TWO_PART_TLDS:
        suffix_parts = two_part.split(".")
        if len(labels) >= len(suffix_parts) + 1:
            if labels[-len(suffix_parts):] == suffix_parts:
                registered_domain = ".".join(labels[-(len(suffix_parts) + 1):])
                subdomains = labels[:-(len(suffix_parts) + 1)]
                return registered_domain, subdomains, two_part

    # Standard single-part TLD fallback
    registered_domain = ".".join(labels[-2:])
    subdomains = labels[:-2]
    tld = labels[-1]
    return registered_domain, subdomains, tld

def check_ip_address(host: str) -> bool:
    """Determine whether the host is an IPv4 or IPv6 address."""
    clean_host = host.strip("[]")
    try:
        ipaddress.ip_address(clean_host)
        return True
    except ValueError:
        pass

    # Check for integer/octal/hex encoded IPv4 (e.g., 2130706433, 0x7f000001)
    if re.match(r'^0x[0-9a-fA-F]+$', clean_host) or (clean_host.isdigit() and len(clean_host) >= 8):
        try:
            val = int(clean_host, 0)
            if 0 <= val <= 0xFFFFFFFF:
                return True
        except ValueError:
            pass

    return False

def check_lookalike_brand(registered_domain: str) -> Tuple[bool, Optional[str], Optional[str]]:
    """Detect typosquatting and visual lookalikes targeting protected brands.
    
    Inspects full domain prefix and hyphenated sub-tokens for character substitution,
    Levenshtein distance, and repeated character tricks.
    Returns (is_lookalike, brand_name, reason).
    """
    domain_main = registered_domain.split(".")[0].lower()
    # Test candidates: both the full main domain and individual hyphen-separated tokens
    raw_tokens = [domain_main]
    if "-" in domain_main:
        raw_tokens.extend([t for t in domain_main.split("-") if t])

    for brand_name, cfg in PROTECTED_BRANDS.items():
        official_domains = cfg["domains"]
        # If this is already an official domain for the brand, it is legitimate
        if any(registered_domain == od or registered_domain.endswith("." + od) for od in official_domains):
            continue

        for base_name in cfg["base_names"]:
            for tok in raw_tokens:
                normalized_tok = (
                    tok.replace("0", "o")
                    .replace("1", "l")
                    .replace("3", "e")
                    .replace("5", "s")
                    .replace("vv", "w")
                    .replace("rn", "m")
                )

                # 1. Exact match with leetspeak substitution (e.g. paypa1, micros0ft)
                if normalized_tok == base_name and tok != base_name:
                    return True, brand_name, f"Character substitution lookalike (token '{tok}' mimics '{base_name}')"

                # 2. Levenshtein edit distance = 1 for base names >= 5 chars
                if len(base_name) >= 5 and abs(len(tok) - len(base_name)) <= 1:
                    dist = levenshtein_distance(tok, base_name)
                    if dist == 1 and tok != base_name:
                        return True, brand_name, f"Typosquatting permutation (token '{tok}' has edit distance 1 from '{base_name}')"

                # 3. Repeated character permutation (e.g., gooogle, appleee)
                dedup_tok = re.sub(r'(.)\1+', r'\1', tok)
                dedup_base = re.sub(r'(.)\1+', r'\1', base_name)
                if dedup_tok == dedup_base and tok != base_name and len(base_name) >= 4:
                    return True, brand_name, f"Repeated character permutation in token '{tok}' targeting '{base_name}'"

    return False, None, None

class WebsiteUrlAnalyzerEngine:
    """Defensive Static Offline Website and URL Analyzer Engine.
    
    Exclusively evaluates lexical, structural, and domain traits of the submitted URL string.
    Strictly offline: never initiates socket connections, HTTP requests, DNS lookups, or remote lookups.
    Computes a transparent 0-100 risk score with false-positive suppression rules.
    """

    def __init__(self, raw_url: str):
        self.submitted_url = raw_url.strip()
        if not self.submitted_url:
            raise ValueError("URL string cannot be empty. Please provide a valid URL to analyze.")

        self.normalized_url = ""
        self.scheme: Optional[str] = None
        self.host = ""
        self.port: Optional[int] = None
        self.path = ""
        self.query = ""
        self.fragment = ""
        self.userinfo = ""

        # Flags & Structure
        self.registered_domain = ""
        self.subdomains: List[str] = []
        self.tld = ""
        self.is_ip = False
        self.is_punycode = False
        self.is_shortener = False
        self.has_userinfo = False
        self.has_redirect_param = False
        self.encoded_chars_count = 0

        # Protected Brand Context
        self.brand_target: Optional[str] = None
        self.is_brand_impersonation = False
        self.is_lookalike = False
        self.is_verified_official = False

        # Output Containers
        self.indicators: List[UrlIndicatorItem] = []
        self.indicator_categories = set()
        self.risk_score = 0
        self.risk_level = "Low"
        self.threat_category = "Potentially Legitimate"
        self.confidence = "High"
        self.verdict = "Low Risk"
        self.detailed_verdict = ""
        self.recommendations: List[str] = []
        self.limitations: List[str] = []

    def execute_analysis(self) -> Dict[str, Any]:
        """Perform comprehensive offline static analysis on the URL string."""
        # 1. Safe normalization and parsing
        self._parse_and_normalize()

        # 2. Protocol analysis
        self._analyze_protocol()

        # 3. Domain architecture and hostname analysis
        self._analyze_domain()

        # 4. Path, parameters, and structural analysis
        self._analyze_structure()

        # 5. Calculate transparent risk score and verdict
        self._calculate_risk_and_verdict()

        # 6. Generate defensive recommendations and disclaimers
        self._generate_recommendations()

        domain_details = DomainDetails(
            domain=self.host,
            registered_domain=self.registered_domain,
            subdomains=self.subdomains,
            subdomain_count=len(self.subdomains),
            tld=self.tld,
            is_ip=self.is_ip,
            is_punycode=self.is_punycode,
            is_shortener=self.is_shortener,
            has_lookalike_brand=self.is_lookalike,
            brand_target=self.brand_target,
        )

        protocol_details = ProtocolDetails(
            scheme=self.scheme,
            is_https=self.scheme == "https",
            is_http=self.scheme == "http",
            is_missing=self.scheme is None,
            transport_security=(
                "Encrypted (HTTPS)" if self.scheme == "https"
                else ("Insecure Plaintext (HTTP)" if self.scheme == "http"
                      else "Unstated / Unknown Transport")
            ),
            explanation=(
                "Explicit HTTPS transport observed. Encrypts data in transit against local eavesdropping, but does NOT establish destination legitimacy or business authenticity."
                if self.scheme == "https"
                else (
                    "Insecure HTTP transport observed. Data transmitted across this connection is completely unencrypted and susceptible to interception."
                    if self.scheme == "http"
                    else "No scheme was explicitly specified. Transport protocol is unstated and cannot be inferred from static syntax."
                )
            ),
        )

        structure_details = UrlStructureDetails(
            path=self.path,
            path_depth=len([seg for seg in self.path.split("/") if seg]),
            query=self.query,
            has_query=bool(self.query),
            has_userinfo=self.has_userinfo,
            has_redirect_param=self.has_redirect_param,
            encoded_chars_count=self.encoded_chars_count,
            url_length=len(self.normalized_url),
        )

        disclaimer = "This assessment uses static URL analysis and heuristic indicators. It does not confirm whether a website is malicious or safe."

        return {
            "name": self.normalized_url[:64] + ("..." if len(self.normalized_url) > 64 else ""),
            "submitted_url": self.submitted_url,
            "normalized_url": self.normalized_url,
            "domain_details": domain_details,
            "protocol_details": protocol_details,
            "structure_details": structure_details,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "threat_category": self.threat_category,
            "confidence": self.confidence,
            "verdict": self.verdict,
            "detailed_verdict": self.detailed_verdict,
            "detected_indicators": self.indicators,
            "recommendations": self.recommendations,
            "limitations": self.limitations,
            "disclaimer": disclaimer,
        }

    def _parse_and_normalize(self):
        """Safely parse the URL into component parts without assumptions."""
        clean = self.submitted_url.strip()

        # Defang standard security tokens safely
        clean = clean.replace("hxxps://", "https://").replace("hxxp://", "http://")
        clean = clean.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")

        # Strip trailing sentence punctuation commonly copied with URLs
        clean = clean.rstrip(".,;:!?>)]'\"")

        lower_clean = clean.lower()
        if lower_clean.startswith("https://"):
            self.scheme = "https"
            to_parse = clean
        elif lower_clean.startswith("http://"):
            self.scheme = "http"
            to_parse = clean
        elif lower_clean.startswith("//"):
            self.scheme = None
            to_parse = "http:" + clean
        else:
            self.scheme = None
            to_parse = "http://" + clean

        parsed = urllib.parse.urlparse(to_parse)

        # Detect and extract userinfo (@) syntax: e.g. http://paypal.com@attacker.com/
        netloc = parsed.netloc
        if "@" in netloc:
            self.has_userinfo = True
            parts = netloc.split("@")
            self.userinfo = "@".join(parts[:-1])
            host_part = parts[-1]
        else:
            host_part = netloc

        # Extract host and port cleanly
        if ":" in host_part and not (host_part.startswith("[") and host_part.endswith("]")):
            host_clean, port_str = host_part.split(":", 1)
            try:
                self.port = int(port_str)
            except ValueError:
                self.port = None
        else:
            host_clean = host_part
            self.port = parsed.port

        self.host = host_clean.lower().strip()
        self.path = parsed.path
        self.query = parsed.query
        self.fragment = parsed.fragment

        # Build clean normalized URL
        scheme_prefix = f"{self.scheme}://" if self.scheme else ""
        user_prefix = f"{self.userinfo}@" if self.has_userinfo else ""
        port_suffix = f":{self.port}" if self.port and self.port not in (80, 443) else ""
        path_norm = self.path or ("/" if self.scheme else "")
        query_suffix = f"?{self.query}" if self.query else ""
        fragment_suffix = f"#{self.fragment}" if self.fragment else ""

        self.normalized_url = f"{scheme_prefix}{user_prefix}{self.host}{port_suffix}{path_norm}{query_suffix}{fragment_suffix}"
        if not self.normalized_url:
            self.normalized_url = self.submitted_url

        # Check for missing or invalid host
        if not self.host:
            raise ValueError(f"Unable to parse a valid domain or hostname from submitted URL '{self.submitted_url}'.")

        # Count percent-encoded tokens
        self.encoded_chars_count = len(re.findall(r'%[0-9a-fA-F]{2}', self.submitted_url))

    def _analyze_protocol(self):
        """Evaluate transport protocol characteristics."""
        if self.scheme == "http":
            self.indicator_categories.add("protocol_insecure")
            self.indicators.append(
                UrlIndicatorItem(
                    category="Protocol",
                    severity="MEDIUM",
                    name="Explicit Insecure Plaintext HTTP Protocol",
                    explanation="The URL specifies unencrypted HTTP transport. Passwords, session cookies, and sensitive data transmitted over this link are vulnerable to on-path interception.",
                    evidence="http://",
                    score_impact=15,
                )
            )
        elif self.scheme == "https":
            # Transparently record HTTPS presence without score penalty
            pass
        else:
            self.indicators.append(
                UrlIndicatorItem(
                    category="Protocol",
                    severity="LOW",
                    name="Unstated Transport Protocol Scheme",
                    explanation="No explicit scheme (HTTP or HTTPS) was provided in the input string. Transport encryption state is unverified and cannot be confirmed from static syntax.",
                    evidence=self.submitted_url[:20],
                    score_impact=0,
                )
            )

        # Non-standard high port check
        if self.port and self.port not in (80, 443, 8080, 8443):
            self.indicator_categories.add("non_standard_port")
            self.indicators.append(
                UrlIndicatorItem(
                    category="Protocol",
                    severity="MEDIUM",
                    name=f"Non-Standard Port ({self.port})",
                    explanation=f"URL specifies custom network port {self.port}. Non-standard web ports are frequently utilized by ephemeral phishing nodes to bypass edge perimeter inspection.",
                    evidence=f":{self.port}",
                    score_impact=12,
                )
            )

    def _analyze_domain(self):
        """Analyze IP destinations, registered domain, subdomains, TLD, lookalikes, and brand spoofing."""
        self.is_ip = check_ip_address(self.host)

        # 1. Raw IP Destination Check
        if self.is_ip:
            self.indicator_categories.add("ip_host")
            self.indicators.append(
                UrlIndicatorItem(
                    category="Domain Architecture",
                    severity="HIGH",
                    name="Raw IP Address Destination",
                    explanation="The URL points directly to a raw numeric IP address rather than a registered domain name. Legitimate corporate and consumer services almost never direct users to raw IPs.",
                    evidence=self.host,
                    score_impact=25,
                )
            )
            self.registered_domain = self.host
            return

        # 2. Extract Registered Domain and Subdomains
        self.registered_domain, self.subdomains, self.tld = extract_registered_domain(self.host)

        # 3. Check Punycode (IDN) and Homoglyphs
        if "xn--" in self.host:
            self.is_punycode = True
            self.indicator_categories.add("punycode")
            try:
                decoded_host = self.host.encode("ascii").decode("idna")
            except Exception:
                decoded_host = self.host

            self.indicators.append(
                UrlIndicatorItem(
                    category="Domain Architecture",
                    severity="HIGH",
                    name="Internationalized Punycode Domain (xn--)",
                    explanation=f"The domain utilizes Punycode encoding (decodes to '{decoded_host}'). Adversaries often use Punycode homoglyphs (lookalike characters from non-Latin scripts) to impersonate familiar brands.",
                    evidence=f"{self.host} -> {decoded_host}",
                    score_impact=22,
                )
            )

        # 4. Check for URL Shortener
        if self.registered_domain in KNOWN_URL_SHORTENERS or self.host in KNOWN_URL_SHORTENERS:
            self.is_shortener = True
            self.indicator_categories.add("shortener")
            self.indicators.append(
                UrlIndicatorItem(
                    category="Obfuscation",
                    severity="MEDIUM",
                    name="Known URL Shortener Service",
                    explanation="The link uses a URL shortener service that obscures the real destination host and path. Often used in phishing lures and SMS campaigns to mask malicious infrastructure.",
                    evidence=self.registered_domain,
                    score_impact=14,
                )
            )

        # 5. Check if domain is an official verified domain of a protected brand
        for b_name, cfg in PROTECTED_BRANDS.items():
            if any(self.registered_domain == od or self.registered_domain.endswith("." + od) for od in cfg["domains"]):
                self.is_verified_official = True
                self.brand_target = b_name
                break

        # 6. Brand in Subdomain / Domain Path Mismatch
        if not self.is_verified_official:
            subdomain_text = ".".join(self.subdomains).lower()
            for b_name, cfg in PROTECTED_BRANDS.items():
                for b_base in cfg["base_names"]:
                    if b_base in subdomain_text or (b_base in self.registered_domain.split(".")[0] and not any(self.registered_domain.endswith(od) for od in cfg["domains"])):
                        self.is_brand_impersonation = True
                        self.brand_target = b_name
                        self.indicator_categories.add("brand_impersonation")
                        self.indicators.append(
                            UrlIndicatorItem(
                                category="Brand Deception",
                                severity="HIGH",
                                name=f"Potential Brand Impersonation: {b_name}",
                                explanation=(
                                    f"The hostname includes brand terminology associated with '{b_name}', but the registered domain "
                                    f"('{self.registered_domain}') is not part of official {b_name} infrastructure."
                                ),
                                evidence=f"Hostname: '{self.host}' vs Official: {', '.join(cfg['domains'][:2])}",
                                score_impact=25,
                            )
                        )
                        break
                if self.is_brand_impersonation:
                    break

        # 7. Typosquatting / Lookalike Domain Heuristics
        if not self.is_verified_official and not self.is_brand_impersonation:
            is_lookalike, lookalike_brand, reason = check_lookalike_brand(self.registered_domain)
            if is_lookalike:
                self.is_lookalike = True
                self.brand_target = lookalike_brand
                self.indicator_categories.add("typosquatting")
                self.indicators.append(
                    UrlIndicatorItem(
                        category="Brand Deception",
                        severity="HIGH",
                        name=f"Lookalike Domain / Typosquatting: {lookalike_brand}",
                        explanation=f"The domain name appears designed to mimic '{lookalike_brand}'. Detail: {reason}.",
                        evidence=self.registered_domain,
                        score_impact=24,
                    )
                )

        # 8. Excessive Subdomains Check
        if len(self.subdomains) >= 3 and not self.is_verified_official:
            self.indicator_categories.add("excessive_subdomains")
            self.indicators.append(
                UrlIndicatorItem(
                    category="Domain Architecture",
                    severity="MEDIUM",
                    name=f"Excessive Subdomain Nesting ({len(self.subdomains)} levels)",
                    explanation=f"The hostname features {len(self.subdomains)} nested subdomain levels above the registered domain. Deep subdomain trees are frequently used to evade domain reputation filters.",
                    evidence=".".join(self.subdomains),
                    score_impact=12,
                )
            )

        # 9. Multi-Hyphenated Domain Check
        hyphen_count = self.host.count("-")
        if hyphen_count >= 3 and not self.is_verified_official:
            self.indicator_categories.add("multi_hyphen")
            self.indicators.append(
                UrlIndicatorItem(
                    category="Domain Architecture",
                    severity="MEDIUM",
                    name=f"High Hyphen Density in Hostname ({hyphen_count} hyphens)",
                    explanation="Multiple hyphens in domain names are a common synthetic naming pattern used in bulk-registered disposable phishing domains.",
                    evidence=self.host,
                    score_impact=10,
                )
            )

        # 10. High-Risk / Disposable TLD Check
        if self.tld in SUSPICIOUS_TLDS and not self.is_verified_official:
            self.indicator_categories.add("suspicious_tld")
            self.indicators.append(
                UrlIndicatorItem(
                    category="Domain Architecture",
                    severity="HIGH",
                    name=f"High-Risk Top-Level Domain (.{self.tld})",
                    explanation=f"The domain utilizes the '.{self.tld}' TLD, which exhibits high prevalence in low-cost automated phishing campaigns.",
                    evidence=f".{self.tld}",
                    score_impact=18,
                )
            )

        # 11. Unusually Long Domain Name
        if len(self.registered_domain) > 35 and not self.is_verified_official:
            self.indicator_categories.add("long_domain")
            self.indicators.append(
                UrlIndicatorItem(
                    category="Domain Architecture",
                    severity="LOW",
                    name=f"Unusually Long Registered Domain ({len(self.registered_domain)} characters)",
                    explanation="Excessively long domain strings are frequently registered by automated kit generators.",
                    evidence=self.registered_domain,
                    score_impact=5,
                )
            )

    def _analyze_structure(self):
        """Analyze URL path, query string, @ userinfo, encoding, and open redirect cues."""
        full_path_and_query = f"{self.path}?{self.query}".lower()

        # 1. Misleading Userinfo (@) Section (RFC 3986 Deception)
        if self.has_userinfo:
            self.indicator_categories.add("userinfo_deception")
            self.indicators.append(
                UrlIndicatorItem(
                    category="Obfuscation",
                    severity="CRITICAL",
                    name="Misleading Userinfo '@' Authority Deception",
                    explanation=(
                        f"The URL contains an '@' character in the authority section ('{self.userinfo}@'). "
                        "Browsers ignore everything before the '@' and navigate directly to the subsequent host. "
                        "This is a classic technique used to trick users into believing they are visiting a reputable site."
                    ),
                    evidence=f"Deceptive prefix: '{self.userinfo}@' -> Actual Destination: '{self.host}'",
                    score_impact=35,
                )
            )

        # 2. Suspicious Keywords in Path or Query
        # If the domain is officially verified, keywords like /login are completely normal
        if not self.is_verified_official:
            matched_kws = [kw for kw in SUSPICIOUS_KEYWORDS if re.search(r'\b' + re.escape(kw) + r'\b', full_path_and_query)]
            if matched_kws:
                # Differentiate severity based on context
                has_domain_anomaly = bool(self.indicator_categories & {"ip_host", "brand_impersonation", "typosquatting", "suspicious_tld", "shortener", "excessive_subdomains"})
                is_insecure = self.scheme == "http"

                if has_domain_anomaly or is_insecure:
                    severity = "HIGH"
                    impact = 18
                    name = f"Credential / Security Keywords on Suspicious Domain: {', '.join(matched_kws[:3])}"
                    explanation = f"URL path/query combines sensitive authentication keywords ({', '.join(matched_kws[:3])}) with anomalous domain or unencrypted transport."
                else:
                    severity = "LOW"
                    impact = 5
                    name = f"Authentication Phrasing in URL: {', '.join(matched_kws[:3])}"
                    explanation = f"URL references authentication terms ({', '.join(matched_kws[:3])}). Standard on many login portals; evaluated conservatively."

                self.indicator_categories.add("phish_keywords")
                self.indicators.append(
                    UrlIndicatorItem(
                        category="Path & Query",
                        severity=severity,
                        name=name,
                        explanation=explanation,
                        evidence=", ".join(matched_kws[:4]),
                        score_impact=impact,
                    )
                )

        # 3. Open Redirect Query Parameter Detection
        redirect_params = re.findall(r'(?:^|[?&])(url|redirect|dest|destination|next|r|link|return|target|goto)=([^&]+)', self.query, re.IGNORECASE)
        if redirect_params:
            for param_name, param_val in redirect_params:
                decoded_val = urllib.parse.unquote(param_val)
                if decoded_val.startswith("http://") or decoded_val.startswith("https://") or "//" in decoded_val:
                    self.has_redirect_param = True
                    self.indicator_categories.add("open_redirect")
                    self.indicators.append(
                        UrlIndicatorItem(
                            category="Path & Query",
                            severity="MEDIUM",
                            name=f"Potential Open Redirect Parameter: '{param_name}'",
                            explanation=f"Query string contains parameter '{param_name}' pointing to an embedded destination URL ('{decoded_val[:40]}...'). Open redirects are frequently abused to bounce victims to hostile portals.",
                            evidence=f"{param_name}={param_val[:50]}",
                            score_impact=14,
                        )
                    )
                    break

        # 4. Excessive Percent Encoding (%xx)
        if self.encoded_chars_count >= 3:
            self.indicator_categories.add("encoded_chars")
            self.indicators.append(
                UrlIndicatorItem(
                    category="Obfuscation",
                    severity="MEDIUM",
                    name=f"High Percent-Encoding Density ({self.encoded_chars_count} encoded tokens)",
                    explanation="Multiple percent-encoded characters (%xx) observed in the URL string, commonly used to conceal malicious payload strings or evade edge regex filters.",
                    evidence=f"{self.encoded_chars_count} hex escapes",
                    score_impact=10,
                )
            )

        # 5. Excessive Path Hierarchy Depth
        segments = [seg for seg in self.path.split("/") if seg]
        if len(segments) >= 5 and not self.is_verified_official:
            self.indicator_categories.add("deep_path")
            self.indicators.append(
                UrlIndicatorItem(
                    category="Path & Query",
                    severity="LOW",
                    name=f"Deep Path Hierarchy ({len(segments)} levels)",
                    explanation="The URL contains an unusually deep directory structure, sometimes employed to bury phishing landing pages within compromised web applications.",
                    evidence=self.path[:60],
                    score_impact=5,
                )
            )

        # 6. Overall URL Length
        url_len = len(self.normalized_url)
        if url_len > 150 and not self.is_verified_official:
            self.indicator_categories.add("long_url")
            self.indicators.append(
                UrlIndicatorItem(
                    category="Path & Query",
                    severity="LOW",
                    name=f"Unusually Long URL ({url_len} characters)",
                    explanation="Excessively long URL string, often generated by automated exploit kits or phishing proxy redirects.",
                    evidence=f"{url_len} characters",
                    score_impact=5,
                )
            )

    def _calculate_risk_and_verdict(self):
        """Compute transparent 0-100 risk score with anti-double-counting and false-positive suppression rules."""
        # Baseline check: If officially verified domain of a protected brand (e.g., google.com, paypal.com, github.com)
        if self.is_verified_official and not self.has_userinfo:
            self.risk_score = 5
            self.risk_level = "Low"
            self.verdict = "Low Risk"
            self.confidence = "High"
            self.threat_category = "Verified Corporate Domain"
            self.detailed_verdict = (
                f"The hostname '{self.host}' corresponds to verified official infrastructure for '{self.brand_target}'. "
                "Static syntax exhibits no anomalous obfuscation or spoofing tactics."
            )
            return

        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for ind in self.indicators:
            severity_counts[ind.severity] = severity_counts.get(ind.severity, 0) + 1

        num_categories = len(self.indicator_categories)

        # Anti-double counting base summation
        raw_score = sum(ind.score_impact for ind in self.indicators)

        # Suppression Rule 1: No threat indicators triggered -> Clean baseline
        if num_categories == 0:
            self.risk_score = 6
            self.risk_level = "Low"
            self.verdict = "Low Risk"
            self.confidence = "High"
            self.threat_category = "Potentially Legitimate"
            self.detailed_verdict = (
                "Static lexical analysis identified no brand impersonation, suspicious TLDs, raw IP destinations, "
                "or URL obfuscation tricks. The URL structure conforms to standard web conventions."
            )
            return

        # Suppression Rule 2: Single isolated weak indicator (only LOW)
        if severity_counts["CRITICAL"] == 0 and severity_counts["HIGH"] == 0 and severity_counts["MEDIUM"] == 0:
            self.risk_score = min(raw_score, 18)
            self.risk_level = "Low"
            self.verdict = "Low Risk"
            self.confidence = "Moderate"
            self.threat_category = "Low-Risk URL"
            self.detailed_verdict = (
                "Only isolated minor structural traits were detected (e.g. standard authentication phrasing or URL length) "
                "without corroborating threat signals. Classified as Low Risk under false-positive protection policy."
            )
            return

        # Classification Rule 3: CRITICAL Indicator present
        if severity_counts["CRITICAL"] > 0:
            self.risk_score = min(max(raw_score, 78), 98)
            self.risk_level = "Critical"
            self.verdict = "Critical Risk"
            self.confidence = "High"
            self.threat_category = self._determine_category()
            self.detailed_verdict = (
                f"High-confidence threat signals detected. The URL employs deceptive structural tactics ({self.indicators[0].name}) "
                "characteristic of targeted social engineering campaigns."
            )
            return

        # Classification Rule 4: Multi-factor convergence with HIGH severity indicators
        if severity_counts["HIGH"] >= 2 or (severity_counts["HIGH"] >= 1 and num_categories >= 2):
            convergence_bonus = (num_categories - 1) * 6
            calculated = raw_score + convergence_bonus
            if calculated >= 75:
                self.risk_score = min(calculated, 95)
                self.risk_level = "Critical"
                self.verdict = "Critical Risk"
            else:
                self.risk_score = min(max(calculated, 52), 74)
                self.risk_level = "High"
                self.verdict = "High Risk"

            self.confidence = "High"
            self.threat_category = self._determine_category()
            self.detailed_verdict = (
                f"Multiple corroborating threat indicators detected across {num_categories} structural categories. "
                f"Combines high-severity signals with anomalous syntax, consistent with {self.threat_category.lower()}."
            )
            return

        # Classification Rule 5: Single HIGH severity indicator without other severe factors
        if severity_counts["HIGH"] == 1:
            self.risk_score = min(max(raw_score, 50), 68)
            self.risk_level = "High"
            self.verdict = "High Risk"
            self.confidence = "Moderate"
            self.threat_category = self._determine_category()
            self.detailed_verdict = (
                f"Elevated risk signal identified ({[ind.name for ind in self.indicators if ind.severity == 'HIGH'][0]}). "
                "Heuristic indicators recommend treating this destination with high caution."
            )
            return

        # Classification Rule 6: MEDIUM severity indicators only -> Moderate Risk (25-49)
        self.risk_score = min(max(raw_score, 28), 46)
        self.risk_level = "Moderate"
        self.verdict = "Suspicious"
        self.confidence = "Moderate"
        self.threat_category = self._determine_category()
        self.detailed_verdict = (
            f"Suspicious URL characteristics observed ({len(self.indicators)} finding(s)). "
            "Exhibits non-standard structural traits (such as unencrypted HTTP, URL shortener, or open redirect parameters)."
        )

    def _determine_category(self) -> str:
        """Assign primary descriptive threat category."""
        if "userinfo_deception" in self.indicator_categories:
            return "Authority Deception (@ Exploit)"
        if self.is_brand_impersonation:
            return f"Brand Impersonation ({self.brand_target})"
        if self.is_lookalike:
            return f"Typosquatting Lookalike ({self.brand_target})"
        if "ip_host" in self.indicator_categories:
            return "Raw IP Destination"
        if "punycode" in self.indicator_categories:
            return "Punycode Homoglyph Spoof"
        if "shortener" in self.indicator_categories:
            return "Obfuscated Destination (Shortener)"
        if "open_redirect" in self.indicator_categories:
            return "Open Redirect Abuse"
        if "suspicious_tld" in self.indicator_categories:
            return "Suspicious Top-Level Domain"
        if "phish_keywords" in self.indicator_categories and "protocol_insecure" in self.indicator_categories:
            return "Insecure Credential Portal"
        return "Suspicious URL Structure"

    def _generate_recommendations(self):
        """Compile actionable defensive recommendations and static limitations."""
        self.limitations = [
            "🛡️ Analysis is strictly static and offline: no HTTP/HTTPS connections, DNS queries, or website scripts were executed.",
            "🔒 Protocol encryption (HTTPS) confirms transport encryption only; it does NOT confirm destination legitimacy or operator authenticity.",
            "👁️ Sophisticated attackers frequently abuse compromised legitimate domains where static URL syntax appears standard.",
            "⚠️ Always verify sensitive domains via authentic corporate bookmarks or independent search results before submitting credentials."
        ]

        if self.risk_level in ("Critical", "High"):
            self.recommendations = [
                "🛑 Do NOT open, visit, or submit credentials, tokens, or personal information on this destination URL.",
                "🔍 Carefully inspect the effective registered domain (eTLD+1) rather than the subdomain prefix.",
                "🚫 If received via email or messaging, report the sender and link to your security operations team.",
                "🛡️ Add this hostname or URL pattern to your organization's DNS sinkhole and web proxy perimeter blocklist.",
                "🔄 If credentials were submitted to this link, immediately change passwords out-of-band and revoke active sessions."
            ]
        elif self.risk_level == "Moderate":
            self.recommendations = [
                "⚠️ Exercise caution: The URL exhibits suspicious traits (e.g., shortener, plaintext HTTP, or open redirect).",
                "🔍 Expand shortened links using safe preview tools or verify the genuine destination out-of-band.",
                "🛡️ Ensure browser anti-phishing protections and multi-factor authentication (MFA) remain active.",
                "📩 Forward the message or link to your IT helpdesk if you did not solicit this interaction."
            ]
        else:
            self.recommendations = [
                "✅ The URL string exhibits standard structural syntax and no overt static deception cues.",
                "👁️ Always verify that your browser address bar displays the intended corporate domain.",
                "🛡️ Maintain standard defensive browsing hygiene and keep browser security updates enabled."
            ]

def analyze_url_string(submitted_url: str) -> Dict[str, Any]:
    """Public entry point for defensive static offline URL phishing analysis."""
    engine = WebsiteUrlAnalyzerEngine(submitted_url)
    return engine.execute_analysis()
