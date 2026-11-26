from typing import List
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from sqlalchemy import desc
from app.core.database import get_db
from app.models.report import Report
from app.models.analysis import Analysis
from app.schemas.report import ReportCreate, ReportResponse

router = APIRouter(prefix="/api/reports", tags=["Reports"])

@router.get("", response_model=List[ReportResponse])
def get_reports(db: Session = Depends(get_db)):
    """List all generated security reports with linked analysis data."""
    reports = db.query(Report).order_by(desc(Report.created_at)).all()
    return reports

@router.get("/{report_id}", response_model=ReportResponse)
def get_report_by_id(report_id: int, db: Session = Depends(get_db)):
    report = db.query(Report).filter(Report.id == report_id).first()
    if not report:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Report #{report_id} not found")
    return report

@router.post("", response_model=ReportResponse, status_code=status.HTTP_201_CREATED)
def create_report(payload: ReportCreate, db: Session = Depends(get_db)):
    """Generate and store a new executive security report for an analysis."""
    analysis = db.query(Analysis).filter(Analysis.id == payload.analysis_id).first()
    if not analysis:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Analysis #{payload.analysis_id} not found")

    summary = payload.summary or (
        f"Automated defensive threat report generated for {analysis.name}. "
        f"Evaluated as {analysis.risk_level.upper()} risk ({analysis.risk_score}/100) under category '{analysis.threat_category}'."
    )

    new_report = Report(
        analysis_id=payload.analysis_id,
        title=payload.title,
        summary=summary
    )
    db.add(new_report)
    db.commit()
    db.refresh(new_report)
    return new_report

@router.delete("/{report_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_report(report_id: int, db: Session = Depends(get_db)):
    report = db.query(Report).filter(Report.id == report_id).first()
    if not report:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Report #{report_id} not found")
    db.delete(report)
    db.commit()
    return None
