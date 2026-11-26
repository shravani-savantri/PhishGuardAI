from datetime import datetime
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field

class FileIndicatorItem(BaseModel):
    category: str = Field("General", description="Indicator category: Packaging & Signature, Executable Code, Script & Macros, Formulas & Injection, Hyperlinks & Relationships, Structural Anomaly, Archive Risk")
    severity: str = Field(..., description="Severity level: CRITICAL, HIGH, MEDIUM, LOW, or INFO")
    name: str = Field(..., description="Descriptive title of the finding")
    explanation: str = Field(..., description="Technical and security reasoning behind the finding")
    evidence: Optional[str] = Field(None, description="Actual observed data, tokens, or offsets from the file")
    detection_method: str = Field(..., description="Inspection method used to verify this finding")
    score_impact: int = Field(0, description="Numerical contribution to the risk score")

class FileMetadataDetails(BaseModel):
    filename: str = Field(..., description="Original filename of the uploaded file")
    detected_format: str = Field(..., description="Detected format: PDF, DOCX, DOCM, XLSX, TXT, CSV, PNG, JPEG, ZIP")
    claimed_extension: str = Field(..., description="Extension supplied in the filename")
    file_size_bytes: int = Field(..., description="Exact file size in bytes")
    file_size_formatted: str = Field(..., description="Human-readable file size string")
    sha256: str = Field(..., description="Cryptographic SHA-256 hash of file contents")
    magic_signature: str = Field(..., description="Identified magic byte signature")
    is_extension_mismatch: bool = Field(False, description="Whether actual format differs from extension")
    mismatch_details: Optional[str] = Field(None, description="Explanation of format mismatch if detected")
    extraction_status: str = Field("Complete", description="Status of inspection: Complete, Partial, Extraction failed")
    format_specific_metadata: Dict[str, Any] = Field(default_factory=dict, description="Metadata specific to the inspected file format")

class FileAnalysisResponse(BaseModel):
    id: int
    analysis_type: str = "file"
    name: str
    metadata: FileMetadataDetails
    risk_score: int = Field(..., ge=0, le=100, description="Calculated static risk score between 0 and 100")
    risk_level: str = Field(..., description="Low, Moderate, High, or Critical")
    threat_category: str = Field(..., description="Primary classification of detected structural risk")
    confidence: str = Field("High", description="Assessment confidence level")
    verdict: str = Field(..., description="No suspicious indicators detected, Suspicious indicators detected, High-risk structural indicators detected, Analysis incomplete, or Unsupported file format")
    detailed_verdict: str = Field(..., description="Explanatory paragraph outlining the analysis outcome")
    detected_indicators: List[FileIndicatorItem] = Field(default_factory=list)
    recommendations: List[str] = Field(default_factory=list)
    limitations: List[str] = Field(default_factory=list)
    disclaimer: str = Field(
        "This assessment uses static file analysis and structural heuristics. It does not execute files or confirm whether a file is completely safe or free of unknown threats.",
        description="Mandatory defensive charter disclaimer"
    )
    created_at: datetime
