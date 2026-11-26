from datetime import datetime
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field
from app.schemas.email_analysis import StaticUrlEvaluation

class ImageMetadata(BaseModel):
    width: int = Field(..., description="Image width in pixels")
    height: int = Field(..., description="Image height in pixels")
    format: str = Field(..., description="Detected image container format: PNG, JPEG, WEBP")
    file_size_kb: float = Field(..., description="File size in kilobytes")
    aspect_ratio: str = Field(..., description="Calculated aspect ratio")

class VisualIndicatorItem(BaseModel):
    category: str = Field("General", description="Indicator category: Deceptive Branding, Credential Prompt, Urgency Language, Address Bar Illusion, Visual Layout")
    severity: str = Field(..., description="Indicator severity: HIGH, MEDIUM, or LOW")
    name: str = Field(..., description="Descriptive name of the visual indicator")
    explanation: str = Field(..., description="Contextual security explanation")
    evidence: Optional[str] = Field(None, description="Specific visual snippet or OCR text match")
    confidence_score: float = Field(1.0, ge=0.0, le=1.0, description="Confidence of the visual observation")

class VisualBrandSignature(BaseModel):
    detected_brand: Optional[str] = Field(None, description="Identified brand profile from visual cues")
    is_impersonation_suspected: bool = Field(False, description="Whether visual impersonation signals are present")
    target_domains: List[str] = Field(default_factory=list, description="Official legitimate domains associated with the brand")
    visual_clues: List[str] = Field(default_factory=list, description="Specific observed visual cues")
    disclaimer: str = Field(
        "Visual observation only; cannot authenticate domain registration or server hosting.",
        description="Defensive boundary disclaimer"
    )

class ExtractedVisualText(BaseModel):
    raw_text: str = Field(..., description="Full text extracted via optical character recognition")
    word_count: int = Field(0, description="Total word count of extracted text")
    ocr_engine_used: str = Field("Windows.Media.Ocr (Native)", description="OCR engine utilized")
    ocr_confidence: str = Field("High", description="High, Medium, or Low")
    observed_urls: List[str] = Field(default_factory=list, description="Raw URLs extracted from visual text")

class ScreenshotAnalysisResponse(BaseModel):
    id: int
    analysis_type: str = "screenshot"
    name: str
    input_summary: str
    risk_score: int = Field(..., ge=0, le=100)
    risk_level: str = Field(..., description="Low, Medium, or High")
    threat_category: str
    confidence: str = Field("High", description="High, Medium, or Moderate")
    verdict: str = Field(..., description="Malicious, Suspicious, or Clean")
    detailed_verdict: str
    image_metadata: ImageMetadata
    extracted_text: ExtractedVisualText
    brand_analysis: VisualBrandSignature
    visual_indicators: List[VisualIndicatorItem] = Field(default_factory=list)
    observed_urls: List[StaticUrlEvaluation] = Field(default_factory=list)
    limitations: List[str] = Field(default_factory=list)
    recommendations: List[str] = Field(default_factory=list)
    created_at: datetime
