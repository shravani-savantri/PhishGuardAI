from typing import Optional
from fastapi import APIRouter, Depends, status, File, UploadFile, Form, HTTPException
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.models.analysis import Analysis
from app.schemas.email_analysis import EmailAnalysisRequest, EmailAnalysisResponse
from app.schemas.screenshot_analysis import ScreenshotAnalysisResponse
from app.schemas.url_analysis import UrlAnalysisRequest, UrlAnalysisResponse
from app.schemas.file_analysis import FileAnalysisResponse
from app.services.email_analyzer import analyze_email_content
from app.services.screenshot_analyzer import analyze_screenshot_content
from app.services.url_analyzer import analyze_url_string
from app.services.file_analyzer import analyze_file_content

router = APIRouter(prefix="/api/analyze", tags=["Analyzers"])

@router.post("/screenshot", response_model=ScreenshotAnalysisResponse, status_code=status.HTTP_201_CREATED)
async def analyze_screenshot_endpoint(
    file: UploadFile = File(..., description="Screenshot image file (PNG, JPEG, WEBP)"),
    suspected_brand: Optional[str] = Form(None, description="Optional suspected target brand"),
    source_url: Optional[str] = Form(None, description="Optional observed page URL"),
    db: Session = Depends(get_db)
):
    """Defensive Optical Screenshot Phishing Analysis.
    
    Validates image container, extracts visible text via Windows native OCR,
    evaluates visual indicators (brand impersonation, credential challenges, address bar illusion),
    and computes a transparent 0-100 score with false-positive suppression.
    Automatically persists result into the SQLite database.
    """
    file_bytes = await file.read()
    filename = file.filename or "screenshot_upload.png"

    try:
        results = await analyze_screenshot_content(
            file_bytes=file_bytes,
            filename=filename,
            suspected_brand=suspected_brand,
            source_url=source_url,
        )
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(ve))
    except RuntimeError as re:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(re))
    except Exception as e:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=f"Optical analysis failed: {str(e)}")

    # Format indicators for DB storage
    db_indicators = [
        f"[{ind.category}] {ind.name} [{ind.severity}]: {ind.explanation}" + (f" (Evidence: '{ind.evidence}')" if ind.evidence else "")
        for ind in results["visual_indicators"]
    ]

    brand_label = results["brand_analysis"].detected_brand or "Generic Interface"
    input_summary = (
        f"Optical analysis of screenshot '{filename}' ({results['image_metadata'].width}x{results['image_metadata'].height} {results['image_metadata'].format}). "
        f"Identified brand context: '{brand_label}'. "
        f"Extracted {results['extracted_text'].word_count} word(s) and {len(results['observed_urls'])} URL(s). "
        f"Verdict: {results['verdict']} ({results['threat_category']})."
    )

    # Persist to SQLite database
    new_record = Analysis(
        analysis_type="screenshot",
        name=f"Screenshot: {filename}",
        input_summary=input_summary,
        risk_score=results["risk_score"],
        risk_level=results["risk_level"],
        threat_category=results["threat_category"],
        verdict=results["verdict"],
        indicators=db_indicators,
        recommendations=results["recommendations"]
    )
    db.add(new_record)
    db.commit()
    db.refresh(new_record)

    return ScreenshotAnalysisResponse(
        id=new_record.id,
        analysis_type="screenshot",
        name=new_record.name,
        input_summary=input_summary,
        risk_score=results["risk_score"],
        risk_level=results["risk_level"],
        threat_category=results["threat_category"],
        confidence=results["confidence"],
        verdict=results["verdict"],
        detailed_verdict=results["detailed_verdict"],
        image_metadata=results["image_metadata"],
        extracted_text=results["extracted_text"],
        brand_analysis=results["brand_analysis"],
        visual_indicators=results["visual_indicators"],
        observed_urls=results["observed_urls"],
        limitations=results["limitations"],
        recommendations=results["recommendations"],
        created_at=new_record.created_at
    )

@router.post("/email", response_model=EmailAnalysisResponse, status_code=status.HTTP_201_CREATED)
def analyze_email_endpoint(payload: EmailAnalysisRequest, db: Session = Depends(get_db)):
    """Defensive Advanced Email Phishing Analysis with false-positive protection.
    
    Extracts indicators across urgency, credential demands, social engineering,
    sender anomalies, offline static URL evaluation, attachment risks, and brand impersonation.
    Automatically persists result into the SQLite database.
    """
    results = analyze_email_content(
        subject=payload.subject,
        sender=payload.sender,
        body=payload.body,
        raw_headers=payload.full_raw_email,
        attachments=payload.attachments
    )

    # Format indicators for DB storage
    db_indicators = [
        f"[{ind.category}] {ind.name} [{ind.severity}]: {ind.explanation}" + (f" (Evidence: '{ind.evidence}')" if ind.evidence else "")
        for ind in results["detected_indicators"]
    ]

    sender_email = results["sender_analysis"].email if results.get("sender_analysis") else payload.sender
    urls_count = len(results.get("extracted_urls", []))
    attach_count = len(results.get("extracted_attachments", []))
    input_summary = (
        f"Inbound email from <{sender_email}>. "
        f"Subject: '{payload.subject}'. "
        f"Statically evaluated {urls_count} link(s) and {attach_count} attachment(s). "
        f"Verdict: {results['verdict']} ({results['threat_category']})."
    )

    # Persist to SQLite database
    new_record = Analysis(
        analysis_type="email",
        name=payload.subject,
        input_summary=input_summary,
        risk_score=results["risk_score"],
        risk_level=results["risk_level"],
        threat_category=results["threat_category"],
        verdict=results["verdict"],
        indicators=db_indicators,
        recommendations=results["recommendations"]
    )
    db.add(new_record)
    db.commit()
    db.refresh(new_record)

    return EmailAnalysisResponse(
        id=new_record.id,
        analysis_type="email",
        name=new_record.name,
        input_summary=input_summary,
        risk_score=results["risk_score"],
        risk_level=results["risk_level"],
        threat_category=results["threat_category"],
        confidence=results["confidence"],
        verdict=results["verdict"],
        detailed_verdict=results["detailed_verdict"],
        detected_indicators=results["detected_indicators"],
        sender_analysis=results["sender_analysis"],
        extracted_urls=results["extracted_urls"],
        extracted_attachments=results["extracted_attachments"],
        header_analysis=results["header_analysis"],
        recommendations=results["recommendations"],
        created_at=new_record.created_at
    )

@router.post("/website", response_model=UrlAnalysisResponse, status_code=status.HTTP_201_CREATED)
@router.post("/url", response_model=UrlAnalysisResponse, status_code=status.HTTP_201_CREATED, include_in_schema=False)
def analyze_website_endpoint(payload: UrlAnalysisRequest, db: Session = Depends(get_db)):
    """Defensive Static Offline Website & URL Phishing Analysis.
    
    Exclusively evaluates lexical, structural, and domain traits of the submitted URL string.
    Strictly offline: never initiates socket connections, HTTP requests, DNS lookups, or remote queries.
    Computes a transparent 0-100 risk score with false-positive suppression rules.
    Automatically persists result into the SQLite database.
    """
    try:
        results = analyze_url_string(payload.url)
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(ve))
    except Exception as e:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=f"URL analysis failed: {str(e)}")

    # Format indicators for DB storage
    db_indicators = [
        f"[{ind.category}] {ind.name} [{ind.severity}]: {ind.explanation}" + (f" (Evidence: '{ind.evidence}')" if ind.evidence else "")
        for ind in results["detected_indicators"]
    ]

    domain_label = results["domain_details"].domain
    input_summary = (
        f"Static offline inspection of '{results['normalized_url']}'. "
        f"Domain: '{domain_label}' ({results['domain_details'].registered_domain or domain_label}). "
        f"Detected {len(results['detected_indicators'])} indicator(s). "
        f"Verdict: {results['verdict']} ({results['threat_category']})."
    )

    # Persist to SQLite database
    new_record = Analysis(
        analysis_type="website",
        name=results["name"],
        input_summary=input_summary,
        risk_score=results["risk_score"],
        risk_level=results["risk_level"],
        threat_category=results["threat_category"],
        verdict=results["verdict"],
        indicators=db_indicators,
        recommendations=results["recommendations"]
    )
    db.add(new_record)
    db.commit()
    db.refresh(new_record)

    return UrlAnalysisResponse(
        id=new_record.id,
        analysis_type="website",
        name=new_record.name,
        submitted_url=results["submitted_url"],
        normalized_url=results["normalized_url"],
        domain_details=results["domain_details"],
        protocol_details=results["protocol_details"],
        structure_details=results["structure_details"],
        risk_score=results["risk_score"],
        risk_level=results["risk_level"],
        threat_category=results["threat_category"],
        confidence=results["confidence"],
        verdict=results["verdict"],
        detailed_verdict=results["detailed_verdict"],
        detected_indicators=results["detected_indicators"],
        recommendations=results["recommendations"],
        limitations=results["limitations"],
        disclaimer=results["disclaimer"],
        created_at=new_record.created_at
    )

@router.post("/file", response_model=FileAnalysisResponse, status_code=status.HTTP_201_CREATED)
async def analyze_file_endpoint(
    file: UploadFile = File(..., description="Uploaded document, image, or ZIP archive"),
    db: Session = Depends(get_db)
):
    """Defensive Static File Phishing & Threat Analysis.
    
    Performs safe static inspection of uploaded documents (.pdf, .docx, .docm, .xlsx, .txt, .csv),
    images (.png, .jpg, .jpeg), and archives (.zip).
    Strictly offline: never detonates or executes files, runs macros, or visits extracted URLs.
    Computes a transparent 0-100 risk score with false-positive suppression rules.
    Automatically persists result into the SQLite database.
    """
    file_bytes = await file.read()
    filename = file.filename or "uploaded_file"

    try:
        results = analyze_file_content(file_bytes=file_bytes, filename=filename)
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(ve))
    except Exception as e:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=f"File analysis failed: {str(e)}")

    # Format indicators for DB storage
    db_indicators = [
        f"[{ind.category}] {ind.name} [{ind.severity}]: {ind.explanation}" + (f" (Evidence: '{ind.evidence}')" if ind.evidence else "")
        for ind in results["detected_indicators"]
    ]

    input_summary = (
        f"Static inspection of file '{results['name']}' ({results['metadata'].detected_format}, "
        f"{results['metadata'].file_size_formatted}, SHA-256: {results['metadata'].sha256[:12]}...). "
        f"Detected {len(results['detected_indicators'])} indicator(s). "
        f"Verdict: {results['verdict']} ({results['threat_category']})."
    )

    # Persist to SQLite database
    new_record = Analysis(
        analysis_type="file",
        name=results["name"],
        input_summary=input_summary,
        risk_score=results["risk_score"],
        risk_level=results["risk_level"],
        threat_category=results["threat_category"],
        verdict=results["verdict"],
        indicators=db_indicators,
        recommendations=results["recommendations"]
    )
    db.add(new_record)
    db.commit()
    db.refresh(new_record)

    return FileAnalysisResponse(
        id=new_record.id,
        analysis_type="file",
        name=new_record.name,
        metadata=results["metadata"],
        risk_score=results["risk_score"],
        risk_level=results["risk_level"],
        threat_category=results["threat_category"],
        confidence=results["confidence"],
        verdict=results["verdict"],
        detailed_verdict=results["detailed_verdict"],
        detected_indicators=results["detected_indicators"],
        recommendations=results["recommendations"],
        limitations=results["limitations"],
        disclaimer=results["disclaimer"],
        created_at=new_record.created_at
    )


