
from pathlib import PurePath

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy.orm import Session

from app.database import get_db
from app.api.auth import get_current_user
from app.models.user import User
from app.models.scan import Scan
from app.services.file_scanner import scan_file, MAX_FILE_SIZE


router = APIRouter(prefix="/api/files", tags=["File Scanner"])


@router.post("/scan")
async def upload_and_scan_file(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if not file.filename:
        raise HTTPException(status_code=400, detail="Filename is required.")

    # Read at most 20 MB + 1 byte to detect oversized uploads.
    data = await file.read(MAX_FILE_SIZE + 1)

    if len(data) > MAX_FILE_SIZE:
        raise HTTPException(
            status_code=413,
            detail="File exceeds the 20 MB upload limit."
        )

    # Keep only the filename, not any supplied directory path.
    filename = PurePath(file.filename.replace("\\", "/")).name

    result = scan_file(filename, data)

    if not result.get("success"):
        raise HTTPException(
            status_code=400,
            detail=result.get("error", "File analysis failed.")
        )

    scan_record = Scan(
        user_id=current_user.id,
        scan_type="file",
        target=filename,
        status="completed",
        result=result,
    )

    db.add(scan_record)
    db.commit()
    db.refresh(scan_record)

    return {
        "message": "File scan completed successfully.",
        "scan_id": scan_record.id,
        "status": scan_record.status,
        "result": result,
    }
