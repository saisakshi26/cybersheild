
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database import get_db
from app.api.auth import get_current_user
from app.models.user import User
from app.models.scan import Scan

from app.services.permission_scanner import analyze_permissions
from app.services.apk_analyzer import extract_apk_permissions


router = APIRouter(
    prefix="/api/permissions",
    tags=["Permission Guardian"]
)

MAX_APK_SIZE = 50 * 1024 * 1024


class PermissionScanRequest(BaseModel):
    source: str
    permissions: list[str] = Field(max_length=200)


def save_permission_scan(db, user_id, target, result):
    scan_record = Scan(
        user_id=user_id,
        scan_type="permission",
        target=target,
        status="completed",
        result=result
    )

    db.add(scan_record)
    db.commit()
    db.refresh(scan_record)

    return scan_record


@router.post("/scan")
def scan_permissions(
    request: PermissionScanRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = analyze_permissions(
        source=request.source,
        permissions=request.permissions
    )

    if not result.get("success"):
        raise HTTPException(status_code=400, detail=result.get("error"))

    scan_record = save_permission_scan(
        db,
        current_user.id,
        f"{request.source} permission analysis",
        result
    )

    return {
        "message": "Permission analysis completed.",
        "scan_id": scan_record.id,
        "status": scan_record.status,
        "result": result
    }


@router.post("/scan-apk")
async def scan_apk(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if not file.filename or not file.filename.lower().endswith(".apk"):
        raise HTTPException(
            status_code=400,
            detail="Please upload an Android APK file."
        )

    data = await file.read(MAX_APK_SIZE + 1)

    if len(data) > MAX_APK_SIZE:
        raise HTTPException(
            status_code=413,
            detail="APK exceeds the 50 MB upload limit."
        )

    extracted = extract_apk_permissions(data)

    if not extracted.get("success"):
        raise HTTPException(
            status_code=400,
            detail=extracted.get("error", "APK analysis failed.")
        )

    analysis = analyze_permissions(
        source="android_apk",
        permissions=extracted["permissions"]
    )

    if not analysis.get("success"):
        raise HTTPException(
            status_code=400,
            detail=analysis.get("error", "Permission analysis failed.")
        )


    result = {
        **analysis,
        "app_name": extracted["app_name"],
        "package_name": extracted["package_name"],
        "version_name": extracted.get("version_name"),
        "version_code": extracted.get("version_code"),
        "target_sdk": extracted.get("target_sdk"),
        "declared_permission_metadata": extracted.get(
            "declared_permission_metadata", []
        ),
        "extracted_permissions": extracted["permissions"],
    }
    

    scan_record = save_permission_scan(
        db,
        current_user.id,
        extracted["app_name"] + " (" + file.filename + ")",
        result
    )

    return {
        "message": "APK permission analysis completed.",
        "scan_id": scan_record.id,
        "status": scan_record.status,
        "result": result
    }
