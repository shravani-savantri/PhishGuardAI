from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, Text, DateTime, JSON
from app.core.database import Base

class Analysis(Base):
    __tablename__ = "analyses"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    analysis_type = Column(String(50), nullable=False, index=True) # email, screenshot, website, file
    name = Column(String(255), nullable=False, index=True)
    input_summary = Column(Text, nullable=True)
    risk_score = Column(Integer, nullable=False, default=0) # 0-100
    risk_level = Column(String(20), nullable=False, default="Low", index=True) # Low, Medium, High
    threat_category = Column(String(100), nullable=False, default="General Analysis")
    verdict = Column(String(50), nullable=False, default="Clean") # Malicious, Suspicious, Clean
    indicators = Column(JSON, nullable=True, default=list) # List of detected threat flags
    recommendations = Column(JSON, nullable=True, default=list) # List of defensive action steps
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
