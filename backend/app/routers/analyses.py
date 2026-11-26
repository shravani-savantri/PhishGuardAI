from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session
from sqlalchemy import desc, or_
from app.core.database import get_db
from app.models.analysis import Analysis
from app.schemas.analysis import AnalysisCreate, AnalysisResponse

router = APIRouter(prefix="/api/analyses", tags=["Analyses"])

@router.get("", response_model=List[AnalysisResponse])
def get_analyses(
    analysis_type: Optional[str] = Query(None, description="Filter by analysis type (email, screenshot, website, file)"),
    risk_level: Optional[str] = Query(None, description="Filter by risk level (Low, Medium, High)"),
    search: Optional[str] = Query(None, description="Search term in name, input_summary, threat_category"),
    sort_by: str = Query("created_at_desc", description="Sort order: created_at_desc, created_at_asc, risk_desc, risk_asc"),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db)
):
    query = db.query(Analysis)

    if analysis_type and analysis_type.lower() != "all":
        query = query.filter(Analysis.analysis_type == analysis_type.lower())

    if risk_level and risk_level.lower() != "all":
        query = query.filter(Analysis.risk_level == risk_level.capitalize())

    if search:
        search_term = f"%{search}%"
        query = query.filter(
            or_(
                Analysis.name.ilike(search_term),
                Analysis.input_summary.ilike(search_term),
                Analysis.threat_category.ilike(search_term),
                Analysis.verdict.ilike(search_term)
            )
        )

    if sort_by == "created_at_asc":
        query = query.order_by(Analysis.created_at.asc())
    elif sort_by == "risk_desc":
        query = query.order_by(Analysis.risk_score.desc())
    elif sort_by == "risk_asc":
        query = query.order_by(Analysis.risk_score.asc())
    else:
        query = query.order_by(desc(Analysis.created_at))

    return query.offset(offset).limit(limit).all()

@router.get("/{analysis_id}", response_model=AnalysisResponse)
def get_analysis_by_id(analysis_id: int, db: Session = Depends(get_db)):
    record = db.query(Analysis).filter(Analysis.id == analysis_id).first()
    if not record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Analysis #{analysis_id} not found")
    return record

@router.post("", response_model=AnalysisResponse, status_code=status.HTTP_201_CREATED)
def create_analysis(payload: AnalysisCreate, db: Session = Depends(get_db)):
    """Simulate or record an analysis result into the database."""
    new_record = Analysis(
        analysis_type=payload.analysis_type.lower(),
        name=payload.name,
        input_summary=payload.input_summary,
        risk_score=payload.risk_score,
        risk_level=payload.risk_level,
        threat_category=payload.threat_category,
        verdict=payload.verdict,
        indicators=payload.indicators or [],
        recommendations=payload.recommendations or []
    )
    db.add(new_record)
    db.commit()
    db.refresh(new_record)
    return new_record

@router.delete("/{analysis_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_analysis(analysis_id: int, db: Session = Depends(get_db)):
    record = db.query(Analysis).filter(Analysis.id == analysis_id).first()
    if not record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Analysis #{analysis_id} not found")
    db.delete(record)
    db.commit()
    return None
