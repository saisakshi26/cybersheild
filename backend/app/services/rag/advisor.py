import os

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.scan import Scan
from app.services.rag.embeddings import is_gemini_configured
from app.services.rag.vector_store import retrieve_relevant_chunks


GEMINI_GENERATE_TIMEOUT = 15
GEMINI_CHAT_MODEL = "gemini-2.5-flash"


def _summarize_scan_for_context(scan: Scan) -> dict:
    """Extract only safe, relevant scan fields for AI grounding."""
    result = scan.result if isinstance(scan.result, dict) else {}
    findings = result.get("findings") or []
    compact_findings = [
        {
            "title": f.get("name") or f.get("title") or f.get("permission"),
            "severity": f.get("severity"),
            "description": f.get("description"),
        }
        for f in findings[:12]
        if isinstance(f, dict)
    ]
    return {
        "scan_id": scan.id,
        "scan_type": scan.scan_type,
        "target": scan.target,
        "status": scan.status,
        "risk_label": result.get("risk_label") or result.get("classification_label"),
        "security_score": result.get("security_score"),
        "findings": compact_findings,
        "recommendations": (result.get("recommendations") or [])[:6],
    }


def _call_gemini_grounded(question: str, kb_chunks: list[dict], scan_contexts: list[dict]) -> tuple[str | None, str]:
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        return None, "not_configured"

    kb_block = "\n\n".join(
        f"[Source: {c['source_title']} | {c['source_reference']}]\n{c['content']}"
        for c in kb_chunks
    ) or "No high-confidence knowledge base chunks matched this query."

    scan_block = (
        "\n\n".join(str(s) for s in scan_contexts)
        if scan_contexts
        else "No user scan reports were attached or found."
    )

    system_prompt = (
        "You are the CyberShield AI Security Advisor. Explain cybersecurity concepts and scan findings "
        "in clear, beginner-friendly language.\n"
        "STRICT RULES:\n"
        "1. Only reference scan results that appear in USER SCAN CONTEXT. Never invent detections, URLs, or scores.\n"
        "2. Never claim a website, file, or app is 100% safe based on missing detections.\n"
        "3. Cite the provided CyberShield Knowledge Base source titles when explaining general concepts.\n"
        "4. If scan context or knowledge context is missing or low-confidence, state that clearly."
    )

    user_prompt = (
        f"USER QUESTION:\n{question}\n\n"
        f"VERIFIED KNOWLEDGE BASE CONTEXT:\n{kb_block}\n\n"
        f"USER SCAN CONTEXT (private to this user):\n{scan_block}"
    )

    endpoint = (
        f"https://generativelanguage.googleapis.com/v1beta/models/"
        f"{GEMINI_CHAT_MODEL}:generateContent?key={api_key}"
    )
    payload = {
        "system_instruction": {"parts": [{"text": system_prompt}]},
        "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
        "generationConfig": {"temperature": 0.2, "maxOutputTokens": 700},
    }

    try:
        with httpx.Client(timeout=GEMINI_GENERATE_TIMEOUT, trust_env=False) as client:
            resp = client.post(endpoint, json=payload)
            resp.raise_for_status()
            candidates = resp.json().get("candidates") or []
            if candidates:
                parts = candidates[0].get("content", {}).get("parts") or []
                text_out = "".join(p.get("text", "") for p in parts).strip()
                if text_out:
                    return text_out, "gemini"
            return None, "empty_response"
    except (httpx.HTTPError, ValueError) as exc:
        return None, f"error:{type(exc).__name__}"


def answer_security_question(
    db: Session,
    user_id: int,
    question: str,
    scan_id: int | None = None,
) -> dict:
    """Run user-scoped RAG retrieval + grounded Gemini explanation."""
    cleaned_question = question.strip()
    if not cleaned_question:
        return {"success": False, "error": "Please enter a security question."}

    # Strict user-level authorization for scan reports
    scan_contexts: list[dict] = []
    if scan_id is not None:
        scan = db.scalar(
            select(Scan).where(Scan.id == scan_id, Scan.user_id == user_id)
        )
        if not scan:
            return {
                "success": False,
                "status_code": 404,
                "error": "Scan report not found for your account.",
            }
        scan_contexts.append(_summarize_scan_for_context(scan))
    else:
        recent_scans = db.scalars(
            select(Scan)
            .where(Scan.user_id == user_id)
            .order_by(Scan.created_at.desc())
            .limit(3)
        ).all()
        scan_contexts = [_summarize_scan_for_context(s) for s in recent_scans]

    # Enrich retrieval query with attached scan type/target if present
    retrieval_query = cleaned_question
    if scan_contexts:
        first = scan_contexts[0]
        retrieval_query = f"{cleaned_question} {first['scan_type']} {first.get('risk_label') or ''}"

    kb_chunks, low_confidence = retrieve_relevant_chunks(db, retrieval_query, top_k=3)

    gemini_ready = is_gemini_configured()
    ai_answer, generation_status = (
        _call_gemini_grounded(cleaned_question, kb_chunks, scan_contexts)
        if gemini_ready
        else (None, "not_configured")
    )

    if ai_answer is None:
        # Honest, grounded fallback using only retrieved KB chunks and actual scan context
        lines = []
        if not gemini_ready:
            lines.append(
                "Gemini API (GEMINI_API_KEY) is not configured on the server, so natural-language AI "
                "synthesis is unavailable. Below is the verified CyberShield knowledge and your actual scan context:"
            )
        else:
            lines.append(
                f"AI synthesis was temporarily unavailable ({generation_status}). "
                "Here is the grounded information retrieved for your question:"
            )

        if scan_contexts:
            s0 = scan_contexts[0]
            lines.append(
                f"\nReferenced Scan #{s0['scan_id']} ({s0['scan_type']}): {s0['target']} — "
                f"{s0.get('risk_label') or s0['status']}."
            )
        if kb_chunks:
            lines.append(f"\nVerified Guidance ({kb_chunks[0]['source_title']}):\n{kb_chunks[0]['content']}")
        elif low_confidence:
            lines.append("\nNo high-confidence knowledge-base match was found for this specific question.")

        ai_answer = "\n".join(lines)

    return {
        "success": True,
        "answer": ai_answer,
        "gemini_configured": gemini_ready,
        "generation_status": generation_status,
        "low_confidence_retrieval": low_confidence,
        "sources": [
            {
                "doc_id": c["doc_id"],
                "topic": c["topic"],
                "source_title": c["source_title"],
                "source_reference": c["source_reference"],
                "similarity": c["similarity"],
                "excerpt": c["content"],
            }
            for c in kb_chunks
        ],
        "referenced_scans": [
            {
                "scan_id": s["scan_id"],
                "scan_type": s["scan_type"],
                "target": s["target"],
                "risk_label": s.get("risk_label"),
            }
            for s in scan_contexts
        ],
        "limitations": [
            "AI explanations are grounded strictly in CyberShield's verified knowledge base and your own saved scans.",
            "AI advice does not replace technical security analysis or guarantee safety.",
        ],
    }
