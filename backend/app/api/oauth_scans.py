from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.database import get_db
from app.models.scan import Scan
from app.models.user import User
from app.services.oauth_scanner import analyze_login_or_oauth_url


router = APIRouter(prefix="/api/oauth", tags=["Login & OAuth Security"])


class OAuthScanRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)


@router.post("/scan")
def scan_oauth_or_login_url(
    request: OAuthScanRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = analyze_login_or_oauth_url(request.url)

    if not result.get("success"):
        raise HTTPException(
            status_code=400,
            detail=result.get("error", "Unable to analyze URL."),
        )

    scan_record = Scan(
        user_id=current_user.id,
        scan_type="oauth",
        target=request.url.strip(),
        status="completed",
        result=result,
    )
    db.add(scan_record)
    db.commit()
    db.refresh(scan_record)

    return {
        "message": "Login & OAuth security analysis completed.",
        "scan_id": scan_record.id,
        "status": scan_record.status,
        "result": result,
    }
