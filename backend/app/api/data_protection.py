from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.database import get_db
from app.models.scan import Scan
from app.models.user import User
from app.services.data_protection import (
    check_email_exposure,
    scan_text_for_sensitive_data,
)


router = APIRouter(prefix="/api/data-protection", tags=["Personal Data Protection"])

MAX_TEXT_FILE_SIZE = 512 * 1024


class EmailExposureRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    consent_given: bool


class TextPiiScanRequest(BaseModel):
    text: str = Field(min_length=1, max_length=100_000)
    consent_given: bool


@router.post("/check-email")
def check_email(
    request: EmailExposureRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = check_email_exposure(request.email, request.consent_given)
    if not result.get("success"):
        raise HTTPException(status_code=400, detail=result.get("error"))

    # Store only the masked identifier, never the raw email input.
    scan_record = Scan(
        user_id=current_user.id,
        scan_type="data_protection",
        target=f"Email check ({result['masked_identifier']})",
        status="completed",
        result=result,
    )
    db.add(scan_record)
    db.commit()
    db.refresh(scan_record)

    return {
        "message": "Email exposure check completed.",
        "scan_id": scan_record.id,
        "status": scan_record.status,
        "result": result,
    }


@router.post("/scan-text")
def scan_pasted_text(
    request: TextPiiScanRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = scan_text_for_sensitive_data(
        request.text, request.consent_given, source_label="Pasted text"
    )
    if not result.get("success"):
        raise HTTPException(status_code=400, detail=result.get("error"))

    scan_record = Scan(
        user_id=current_user.id,
        scan_type="data_protection",
        target="Pasted text PII inspection",
        status="completed",
        result=result,
    )
    db.add(scan_record)
    db.commit()
    db.refresh(scan_record)

    return {
        "message": "Sensitive data inspection completed.",
        "scan_id": scan_record.id,
        "status": scan_record.status,
        "result": result,
    }


@router.post("/scan-file")
async def scan_text_file(
    consent_given: bool = Form(...),
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if not consent_given:
        raise HTTPException(
            status_code=400,
            detail="Explicit user consent is required before inspecting file contents.",
        )
    if not file.filename:
        raise HTTPException(status_code=400, detail="Filename is required.")

    data = await file.read(MAX_TEXT_FILE_SIZE + 1)
    if len(data) > MAX_TEXT_FILE_SIZE:
        raise HTTPException(status_code=413, detail="File exceeds the 512 KB text inspection limit.")

    decoded = data.decode("utf-8", errors="replace")
    result = scan_text_for_sensitive_data(
        decoded, consent_given=True, source_label=file.filename
    )
    if not result.get("success"):
        raise HTTPException(status_code=400, detail=result.get("error"))

    scan_record = Scan(
        user_id=current_user.id,
        scan_type="data_protection",
        target=f"File PII check ({file.filename})",
        status="completed",
        result=result,
    )
    db.add(scan_record)
    db.commit()
    db.refresh(scan_record)

    return {
        "message": "File sensitive data inspection completed.",
        "scan_id": scan_record.id,
        "status": scan_record.status,
        "result": result,
    }
