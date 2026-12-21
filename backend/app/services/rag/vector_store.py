import math
import re

from sqlalchemy import delete, func, select, text
from sqlalchemy.orm import Session

from app.knowledge.kb_data import CYBERSECURITY_KNOWLEDGE_BASE
from app.models.knowledge import KnowledgeChunk
from app.services.rag.chunker import chunk_text
from app.services.rag.embeddings import generate_gemini_embedding, is_gemini_configured


TOKEN_RE = re.compile(r"[a-z0-9]+")
STOPWORDS = {
    "the", "and", "for", "with", "that", "this", "from", "are", "was", "were",
    "can", "will", "you", "your", "not", "but", "have", "has", "how", "what",
    "why", "when", "where", "which", "who", "into", "about", "they", "them",
}


def check_pgvector_support(db: Session) -> dict:
    """Evaluate whether the pgvector extension is available in PostgreSQL."""
    try:
        dialect = db.bind.dialect.name if db.bind is not None else "unknown"
        if dialect != "postgresql":
            return {"pgvector_available": False, "reason": f"dialect:{dialect}"}

        ext = db.scalar(
            text("SELECT extname FROM pg_extension WHERE extname = 'vector'")
        )
        if ext == "vector":
            return {"pgvector_available": True, "reason": "enabled"}

        available = db.scalar(
            text("SELECT name FROM pg_available_extensions WHERE name = 'vector'")
        )
        return {
            "pgvector_available": bool(available),
            "reason": "available_not_enabled" if available else "extension_not_installed",
        }
    except Exception as exc:
        return {"pgvector_available": False, "reason": f"check_failed:{type(exc).__name__}"}


def _cosine_similarity(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    norm_a = math.sqrt(sum(x * x for x in a))
    norm_b = math.sqrt(sum(y * y for y in b))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return dot / (norm_a * norm_b)


def _lexical_similarity(query: str, content: str, topic: str) -> float:
    q_tokens = {t for t in TOKEN_RE.findall(query.lower()) if len(t) > 2 and t not in STOPWORDS}
    if not q_tokens:
        return 0.0
    c_tokens = {t for t in TOKEN_RE.findall((content + " " + topic).lower()) if len(t) > 2}
    if not c_tokens:
        return 0.0
    overlap = q_tokens & c_tokens
    return len(overlap) / math.sqrt(len(q_tokens) * min(len(c_tokens), 40))


def ingest_knowledge_base(db: Session, refresh: bool = False) -> dict:
    """Ingest verified cybersecurity knowledge base into knowledge_chunks."""
    existing_count = db.scalar(select(func.count(KnowledgeChunk.id))) or 0
    if existing_count > 0 and not refresh:
        return {"ingested": False, "chunk_count": existing_count, "message": "Knowledge base already indexed."}

    if refresh and existing_count > 0:
        db.execute(delete(KnowledgeChunk))
        db.commit()

    created = 0
    embeddings_used = 0

    for doc in CYBERSECURITY_KNOWLEDGE_BASE:
        chunks = chunk_text(doc["content"])
        for idx, chunk in enumerate(chunks):
            vec, provider = generate_gemini_embedding(chunk)
            if vec is not None:
                embeddings_used += 1
            row = KnowledgeChunk(
                doc_id=doc["doc_id"],
                topic=doc["topic"],
                source_title=doc["source_title"],
                source_reference=doc["source_reference"],
                chunk_index=idx,
                content=chunk,
                embedding=vec,
                embedding_provider=provider if vec is not None else "lexical_fallback",
            )
            db.add(row)
            created += 1

    db.commit()
    return {
        "ingested": True,
        "chunk_count": created,
        "gemini_embeddings_count": embeddings_used,
        "message": f"Ingested {created} knowledge chunks.",
    }


def retrieve_relevant_chunks(
    db: Session,
    query: str,
    top_k: int = 3,
    min_score: float = 0.18,
) -> tuple[list[dict], bool]:
    """Retrieve top-k relevant knowledge chunks using vector similarity or lexical fallback."""
    # Ensure KB is populated automatically on first query
    if (db.scalar(select(func.count(KnowledgeChunk.id))) or 0) == 0:
        ingest_knowledge_base(db, refresh=False)

    chunks = db.scalars(select(KnowledgeChunk)).all()
    if not chunks:
        return [], True

    query_vec, _ = generate_gemini_embedding(query) if is_gemini_configured() else (None, "not_configured")

    scored: list[tuple[float, KnowledgeChunk]] = []
    for chunk in chunks:
        if query_vec is not None and isinstance(chunk.embedding, list) and len(chunk.embedding) == len(query_vec):
            score = _cosine_similarity(query_vec, chunk.embedding)
        else:
            score = _lexical_similarity(query, chunk.content, chunk.topic)
        scored.append((score, chunk))

    scored.sort(key=lambda item: item[0], reverse=True)
    top_matches = [
        {
            "chunk_id": ch.id,
            "doc_id": ch.doc_id,
            "topic": ch.topic,
            "source_title": ch.source_title,
            "source_reference": ch.source_reference,
            "content": ch.content,
            "similarity": round(float(score), 4),
        }
        for score, ch in scored[:top_k]
        if score > 0
    ]

    low_confidence = not top_matches or top_matches[0]["similarity"] < min_score
    return top_matches, low_confidence
