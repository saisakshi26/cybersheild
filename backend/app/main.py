
import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from dotenv import load_dotenv

# Load environment variables before importing security configuration.
load_dotenv()

from fastapi import FastAPI, Depends
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import select, text
from sqlalchemy.orm import Session
from app.api.file_scans import router as file_scans_router
from app.database import Base, engine, get_db
from app.models.user import User
from app.models.scan import Scan
from app.models.knowledge import KnowledgeChunk
from app.api.auth import router as auth_router, get_current_user
from app.api.scans import router as scans_router
from app.api.permission_scans import router as permission_scans_router
from app.api.oauth_scans import router as oauth_scans_router
from app.api.data_protection import router as data_protection_router
from app.api.cleanup import router as cleanup_router
from app.api.advisor import router as advisor_router
from app.api.phishing import router as phishing_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Create the initial database tables.
    Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(
    title="CyberShield API",
    description="Digital Security and Protection Platform",
    version="1.0.0",
    lifespan=lifespan
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ],
    allow_origin_regex=r"^chrome-extension://[a-z]{32}$",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)
app.include_router(scans_router)
app.include_router(file_scans_router)
app.include_router(permission_scans_router)
app.include_router(oauth_scans_router)
app.include_router(data_protection_router)
app.include_router(cleanup_router)
app.include_router(advisor_router)
app.include_router(phishing_router)


@app.get("/")
def home():
    return {
        "message": "Welcome to CyberShield API",
        "status": "running",
        "project": "CyberShield"
    }


@app.get("/api/health")
def health_check():
    return {
        "status": "healthy",
        "service": "CyberShield Backend",
        "timestamp": datetime.now(timezone.utc).isoformat()
    }


@app.get("/api/database/status")
def database_status():
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))

        return {
            "status": "connected",
            "database": "cybershield_db",
            "message": "CyberShield database is working."
        }
    except Exception:
        return {
            "status": "error",
            "message": "Database connection failed."
        }


@app.get("/api/dashboard/overview")
def dashboard_overview(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scans = db.scalars(
        select(Scan)
        .where(Scan.user_id == current_user.id)
        .order_by(Scan.created_at.desc())
    ).all()

    total_scans = len(scans)
    websites_scanned = sum(1 for s in scans if s.scan_type == "website")
    files_analyzed = sum(1 for s in scans if s.scan_type == "file")
    permissions_scanned = sum(1 for s in scans if s.scan_type == "permission")
    oauth_scanned = sum(1 for s in scans if s.scan_type == "oauth")
    data_protection_scanned = sum(1 for s in scans if s.scan_type == "data_protection")

    critical_risks = 0
    high_risks = 0
    medium_risks = 0
    low_risks = 0
    recent_alerts = []

    for scan in scans:
        if not isinstance(scan.result, dict):
            continue
        scan_high_or_crit = 0
        for finding in scan.result.get("findings", []):
            if not isinstance(finding, dict):
                continue
            severity = str(finding.get("severity", "")).lower()
            if severity == "critical":
                critical_risks += 1
                scan_high_or_crit += 1
            elif severity == "high":
                high_risks += 1
                scan_high_or_crit += 1
            elif severity == "medium":
                medium_risks += 1
            elif severity == "low":
                low_risks += 1

        if scan_high_or_crit > 0 and len(recent_alerts) < 5:
            recent_alerts.append({
                "scan_id": scan.id,
                "scan_type": scan.scan_type,
                "target": scan.target,
                "high_count": scan_high_or_crit,
                "created_at": scan.created_at.isoformat() if scan.created_at else None,
            })

    risks_identified = critical_risks + high_risks + medium_risks
    completed_scans = sum(1 for s in scans if s.status == "completed")

    if completed_scans == 0:
        security_score = None
        message = "No completed security scans yet."
    else:
        raw_score = (
            100
            - (critical_risks * 25)
            - (high_risks * 15)
            - (medium_risks * 5)
            - (low_risks * 1)
        )
        security_score = max(0, min(100, raw_score))
        message = f"Calculated from {completed_scans} completed scan(s)."

    recent_activity = [
        {
            "id": s.id,
            "scan_type": s.scan_type,
            "target": s.target,
            "status": s.status,
            "created_at": s.created_at.isoformat() if s.created_at else None,
        }
        for s in scans[:5]
    ]

    return {
        "security_score": security_score,
        "total_scans": total_scans,
        "websites_scanned": websites_scanned,
        "files_analyzed": files_analyzed,
        "permissions_scanned": permissions_scanned,
        "oauth_scanned": oauth_scanned,
        "data_protection_scanned": data_protection_scanned,
        "risks_identified": risks_identified,
        "critical_risks": critical_risks,
        "high_risks": high_risks,
        "medium_risks": medium_risks,
        "low_risks": low_risks,
        "risk_distribution": [
            {"name": "Critical", "count": critical_risks},
            {"name": "High", "count": high_risks},
            {"name": "Medium", "count": medium_risks},
            {"name": "Low", "count": low_risks},
        ],
        "recent_alerts": recent_alerts,
        "recent_activity": recent_activity,
        "message": message,
    }


@app.get("/api/system/integrations")
def integration_status(current_user: User = Depends(get_current_user)):
    """Report which optional threat-intelligence and AI integrations are configured (no secrets exposed)."""
    return {
        "google_safe_browsing": bool(os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()),
        "virustotal": bool(os.getenv("VIRUSTOTAL_API_KEY", "").strip()),
        "hibp": bool(os.getenv("HIBP_API_KEY", "").strip()),
        "gemini_ai": bool(os.getenv("GEMINI_API_KEY", "").strip()),
    }