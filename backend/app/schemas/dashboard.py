from typing import List, Dict, Any
from pydantic import BaseModel
from app.schemas.analysis import AnalysisResponse

class MetricCardData(BaseModel):
    title: str
    value: str
    numeric_value: int
    change_pct: str
    is_positive_trend: bool
    status_label: str

class ThreatActivityPoint(BaseModel):
    date: str
    total: int
    threats: int
    safe: int

class CategoryDistribution(BaseModel):
    name: str # Email, Website, File, Screenshot
    value: int
    percentage: float
    color: str

class RiskDistribution(BaseModel):
    low: int
    medium: int
    high: int
    low_pct: float
    medium_pct: float
    high_pct: float

class SecurityAlertItem(BaseModel):
    id: str
    title: str
    category: str
    severity: str # critical, high, medium, low
    timestamp: str
    description: str

class DashboardStatsResponse(BaseModel):
    metrics: Dict[str, MetricCardData]
    threat_activity: List[ThreatActivityPoint]
    threat_distribution: List[CategoryDistribution]
    risk_distribution: RiskDistribution
    recent_analyses: List[AnalysisResponse]
    security_alerts: List[SecurityAlertItem]
