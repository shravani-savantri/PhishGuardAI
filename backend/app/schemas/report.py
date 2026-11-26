from datetime import datetime
from typing import Optional
from pydantic import BaseModel, ConfigDict, Field
from app.schemas.analysis import AnalysisResponse

class ReportCreate(BaseModel):
    analysis_id: int = Field(..., description="ID of the analysis to generate a report for")
    title: str = Field(..., description="Report title")
    summary: Optional[str] = Field(None, description="Executive threat summary")

class ReportResponse(BaseModel):
    id: int
    analysis_id: int
    title: str
    summary: Optional[str] = None
    created_at: datetime
    analysis: Optional[AnalysisResponse] = None

    model_config = ConfigDict(from_attributes=True)
