from datetime import datetime
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field

class UrlAnalysisRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048, description="Target URL string to statically inspect")

class UrlIndicatorItem(BaseModel):
    category: str = Field("General", description="Indicator category: Protocol, Domain Architecture, Brand Deception, Obfuscation, Path & Query")
    severity: str = Field(..., description="Indicator severity: CRITICAL, HIGH, MEDIUM, or LOW")
    name: str = Field(..., description="Descriptive name of the indicator")
    explanation: str = Field(..., description="Security explanation and reasoning")
    evidence: Optional[str] = Field(None, description="Specific substring or trait observed")
    score_impact: int = Field(0, description="Numerical contribution to the risk score")

class DomainDetails(BaseModel):
    domain: str = Field(..., description="Extracted hostname/domain")
    registered_domain: str = Field(..., description="Effective registered domain (eTLD+1)")
    subdomains: List[str] = Field(default_factory=list, description="Subdomain labels")
    subdomain_count: int = Field(0, description="Number of subdomain labels")
    tld: str = Field("", description="Top-level domain extension")
    is_ip: bool = Field(False, description="Whether host is a raw IPv4/IPv6 address")
    is_punycode: bool = Field(False, description="Whether domain uses IDN Punycode encoding (xn--)")
    is_shortener: bool = Field(False, description="Whether domain belongs to a known URL shortener service")
    has_lookalike_brand: bool = Field(False, description="Whether domain mimics a protected brand")
    brand_target: Optional[str] = Field(None, description="Identified brand target if lookalike or impersonation is suspected")

class ProtocolDetails(BaseModel):
    scheme: Optional[str] = Field(None, description="Explicitly stated scheme (http, https, or None)")
    is_https: bool = Field(False, description="Whether explicit HTTPS is present")
    is_http: bool = Field(False, description="Whether explicit HTTP is present")
    is_missing: bool = Field(False, description="Whether protocol scheme was omitted in the input")
    transport_security: str = Field(..., description="Human-readable protocol classification")
    explanation: str = Field(..., description="Defensive context regarding encryption and legitimacy")

class UrlStructureDetails(BaseModel):
    path: str = Field("", description="URL path component")
    path_depth: int = Field(0, description="Number of hierarchical path segments")
    query: str = Field("", description="URL query string")
    has_query: bool = Field(False, description="Whether query parameters exist")
    has_userinfo: bool = Field(False, description="Whether URL contains deceptive userinfo (@) syntax")
    has_redirect_param: bool = Field(False, description="Whether open redirect query parameters were detected")
    encoded_chars_count: int = Field(0, description="Count of percent-encoded characters")
    url_length: int = Field(0, description="Total character length of the URL")

class UrlAnalysisResponse(BaseModel):
    id: int
    analysis_type: str = "website"
    name: str
    submitted_url: str
    normalized_url: str
    domain_details: DomainDetails
    protocol_details: ProtocolDetails
    structure_details: UrlStructureDetails
    risk_score: int = Field(..., ge=0, le=100, description="Overall risk score between 0 and 100")
    risk_level: str = Field(..., description="Low (0-24), Moderate (25-49), High (50-74), Critical (75-100)")
    threat_category: str
    confidence: str = Field("High", description="Assessment confidence level")
    verdict: str = Field(..., description="Low Risk, Suspicious, High Risk, or Critical Risk")
    detailed_verdict: str
    detected_indicators: List[UrlIndicatorItem] = Field(default_factory=list)
    recommendations: List[str] = Field(default_factory=list)
    limitations: List[str] = Field(default_factory=list)
    disclaimer: str
    created_at: datetime
