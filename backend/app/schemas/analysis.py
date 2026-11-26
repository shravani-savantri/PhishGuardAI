from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel, ConfigDict, Field

class AnalysisBase(BaseModel):
    analysis_type: str = Field(..., description="Type of analysis: email, screenshot, website, or file")
    name: str = Field(..., description="Name or identifier of the analysis item")
    input_summary: Optional[str] = Field(None, description="Brief summary of input parameters/content")
    risk_score: int = Field(0, ge=0, le=100, description="Risk score from 0 to 100")
    risk_level: str = Field("Low", description="Risk classification: Low, Medium, High")
    threat_category: str = Field("General Analysis", description="Category of threat detected")
    verdict: str = Field("Clean", description="Verdict: Malicious, Suspicious, or Clean")
    indicators: List[str] = Field(default_factory=list, description="Observed threat indicators")
    recommendations: List[str] = Field(default_factory=list, description="Defensive mitigation steps")

class AnalysisCreate(AnalysisBase):
    pass

class AnalysisResponse(AnalysisBase):
    id: int
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)
