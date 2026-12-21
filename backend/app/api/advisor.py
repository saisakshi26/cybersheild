from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.database import get_db
from app.models.knowledge import KnowledgeChunk
from app.models.user import User
from app.services.rag.advisor import answer_security_question
from app.services.rag.embeddings import is_gemini_configured
from app.services.rag.vector_store import check_pgvector_support, ingest_knowledge_base


router = APIRouter(prefix="/api/advisor", tags=["AI Security Advisor"])


class AdvisorQuestionRequest(BaseModel):
    question: str = Field(min_length=2, max_length=2000)
    scan_id: int | None = None


@router.get("/status")
def advisor_status(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    chunk_count = db.scalar(select(func.count(KnowledgeChunk.id))) or 0
    pgvector_info = check_pgvector_support(db)
    return {
        "gemini_configured": is_gemini_configured(),
        "chunk_count": chunk_count,
        "pgvector": pgvector_info,
    }


@router.post("/ingest")
def ingest_kb(
    refresh: bool = Query(default=False),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return ingest_knowledge_base(db, refresh=refresh)


@router.post("/ask")
def ask_advisor(
    request: AdvisorQuestionRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = answer_security_question(
        db=db,
        user_id=current_user.id,
        question=request.question,
        scan_id=request.scan_id,
    )

    if not result.get("success"):
        raise HTTPException(
            status_code=result.get("status_code", 400),
            detail=result.get("error", "Unable to answer security question."),
        )

    return result
