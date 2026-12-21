
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.services.website_scanner import scan_website
from app.services.pdf_report import generate_scan_pdf
from app.database import get_db
from app.models.user import User
from app.models.scan import Scan
from app.api.auth import get_current_user
from app.schemas.scan import ScanCreate, ScanResponse


router = APIRouter(prefix="/api/scans", tags=["Security Scans"])


@router.post(
    "/",
    response_model=ScanResponse,
    status_code=status.HTTP_201_CREATED
)
def create_scan(
    scan_data: ScanCreate,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)]
):
    scan_type = scan_data.scan_type.strip().lower()
    target = scan_data.target.strip()

    allowed_types = {
        "website",
        "file",
        "permission",
        "oauth",
        "data_protection",
    }

    if scan_type not in allowed_types:
        raise HTTPException(
            status_code=400,
            detail="Unsupported scan type."
        )

    if not target:
        raise HTTPException(
            status_code=400,
            detail="Scan target cannot be empty."
        )

    scan = Scan(
        user_id=current_user.id,
        scan_type=scan_type,
        target=target,
        status="pending",
        result=None,
    )

    db.add(scan)
    db.commit()
    db.refresh(scan)

    return scan


@router.get("/", response_model=list[ScanResponse])
def get_my_scans(
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)]
):
    scans = db.scalars(
        select(Scan)
        .where(Scan.user_id == current_user.id)
        .order_by(Scan.created_at.desc())
    ).all()

    return scans

@router.post(
    "/website",
    response_model=ScanResponse,
    status_code=status.HTTP_201_CREATED
)
def run_website_scan(
    scan_data: ScanCreate,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)]
):
    if scan_data.scan_type.strip().lower() != "website":
        raise HTTPException(
            status_code=400,
            detail="This endpoint only supports website scans."
        )

    target = scan_data.target.strip()

    if not target or len(target) > 2048:
        raise HTTPException(
            status_code=400,
            detail="Invalid website URL."
        )

    result = scan_website(target)

    scan = Scan(
        user_id=current_user.id,
        scan_type="website",
        target=target,
        status="completed" if result["success"] else "failed",
        result=result
    )

    db.add(scan)
    db.commit()
    db.refresh(scan)

    return scan


@router.get("/{scan_id}/pdf")
def download_scan_pdf(
    scan_id: int,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
):
    scan = db.scalar(
        select(Scan).where(Scan.id == scan_id, Scan.user_id == current_user.id)
    )
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan report not found.",
        )

    pdf_bytes = generate_scan_pdf(scan)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="cybershield-report-{scan.id}.pdf"'
        },
    )
