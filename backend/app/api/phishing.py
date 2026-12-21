from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.database import get_db
from app.models.scan import Scan
from app.models.user import User
from app.services.phishing_analyzer import analyze_suspicious_message


router = APIRouter(prefix="/api/phishing", tags=["Phishing Message Analyzer"])


class PhishingMessageRequest(BaseModel):
    message: str = Field(min_length=5, max_length=50_000)
    sender: str | None = Field(default=None, max_length=255)
    reply_to: str | None = Field(default=None, max_length=255)
    label: str | None = Field(default=None, max_length=120)


@router.post("/analyze-message")
def analyze_message(
    request: PhishingMessageRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = analyze_suspicious_message(
        text=request.message,
        sender=request.sender,
        reply_to=request.reply_to,
    )
    if not result.get("success"):
        raise HTTPException(status_code=400, detail=result.get("error", "Analysis failed."))

    target_label = (request.label or "").strip() or (
        f"Message check ({len(result['extracted_links'])} link(s))"
    )
    scan_record = Scan(
        user_id=current_user.id,
        scan_type="phishing_message",
        target=target_label[:200],
        status="completed",
        result=result,
    )
    db.add(scan_record)
    db.commit()
    db.refresh(scan_record)

    return {
        "message": "Phishing message analysis completed.",
        "scan_id": scan_record.id,
        "status": scan_record.status,
        "result": result,
    }
