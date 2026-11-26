from datetime import datetime
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field

class EmailAnalysisRequest(BaseModel):
    subject: str = Field(..., min_length=1, description="Email subject line")
    sender: str = Field(..., min_length=1, description="Sender email or From: header")
    body: str = Field(..., min_length=1, description="Email message body or HTML content")
    full_raw_email: Optional[str] = Field(None, description="Optional raw RFC822 email or headers")
    attachments: Optional[List[str]] = Field(default_factory=list, description="Optional list of attachment filenames")

class DetectedIndicatorItem(BaseModel):
    category: str = Field("General", description="Indicator category: Urgency, Credential Theft, Social Engineering, Sender/Domain, Header Security, Static URL, Attachment Risk, Brand Impersonation")
    severity: str = Field(..., description="Indicator severity: HIGH, MEDIUM, or LOW")
    name: str = Field(..., description="Descriptive name of the indicator")
    explanation: str = Field(..., description="Contextual reason and threat explanation")
    evidence: Optional[str] = Field(None, description="Specific matched pattern or evidence snippet")

class SenderAnalysisDetails(BaseModel):
    email: str = Field(..., description="Extracted sender address")
    display_name: Optional[str] = Field(None, description="Extracted display name")
    domain: str = Field(..., description="Sender domain")
    is_suspicious: bool = Field(False, description="Whether suspicious domain traits were detected")
    flags: List[str] = Field(default_factory=list, description="Specific flags associated with the sender")

class StaticUrlEvaluation(BaseModel):
    url: str = Field(..., description="Extracted URL")
    domain: str = Field(..., description="Extracted host/domain")
    is_https: bool = Field(..., description="Whether HTTPS transport is present")
    is_ip: bool = Field(..., description="Whether host is a raw IP address")
    risk_level: str = Field(..., description="Static risk: HIGH, MEDIUM, or LOW")
    flags: List[str] = Field(default_factory=list, description="Static heuristic flags detected")

class AttachmentEvaluation(BaseModel):
    filename: str = Field(..., description="Name of the attachment file")
    extension: str = Field(..., description="Extracted file extension")
    is_dangerous: bool = Field(False, description="Whether the file extension poses high execution risk")
    risk_level: str = Field("LOW", description="Risk level: HIGH, MEDIUM, or LOW")
    flags: List[str] = Field(default_factory=list, description="Specific threat flags detected")

class HeaderAnalysisDetails(BaseModel):
    has_headers: bool = False
    reply_to: Optional[str] = None
    reply_to_mismatch: bool = False
    spf_status: Optional[str] = None
    dkim_status: Optional[str] = None
    flags: List[str] = Field(default_factory=list)

class EmailAnalysisResponse(BaseModel):
    id: int
    analysis_type: str = "email"
    name: str
    input_summary: str
    risk_score: int = Field(..., ge=0, le=100)
    risk_level: str = Field(..., description="Low, Medium, or High")
    threat_category: str
    confidence: str = Field("High", description="High, Medium, or Moderate")
    verdict: str = Field(..., description="Malicious, Suspicious, or Clean")
    detailed_verdict: str
    detected_indicators: List[DetectedIndicatorItem] = Field(default_factory=list)
    sender_analysis: SenderAnalysisDetails
    extracted_urls: List[StaticUrlEvaluation] = Field(default_factory=list)
    extracted_attachments: List[AttachmentEvaluation] = Field(default_factory=list)
    header_analysis: Optional[HeaderAnalysisDetails] = None
    recommendations: List[str] = Field(default_factory=list)
    created_at: datetime
