from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.database import get_db
from app.models.scan import Scan
from app.models.user import User
from app.services.digital_cleanup import build_cleanup_audit


router = APIRouter(prefix="/api/cleanup", tags=["Digital Cleanup Assistant"])


@router.get("/audit")
def get_cleanup_audit(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    scans = db.scalars(
        select(Scan)
        .where(Scan.user_id == current_user.id)
        .order_by(Scan.created_at.desc())
    ).all()

    return build_cleanup_audit(scans)


@router.delete("/scans/{scan_id}")
def delete_scan_record(
    scan_id: int,
    confirm: bool = Query(default=False),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if not confirm:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Explicit confirmation (confirm=true) is required before deleting a scan record.",
        )

    scan = db.scalar(
        select(Scan).where(Scan.id == scan_id, Scan.user_id == current_user.id)
    )
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan record not found.",
        )

    db.delete(scan)
    db.commit()

    return {"message": f"Scan #{scan_id} removed from your CyberShield history."}
