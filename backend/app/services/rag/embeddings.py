import os

import httpx


GEMINI_TIMEOUT = 12
EMBEDDING_MODEL = "gemini-embedding-001"


def is_gemini_configured() -> bool:
    return bool(os.getenv("GEMINI_API_KEY", "").strip())


def generate_gemini_embedding(text: str) -> tuple[list[float] | None, str]:
    """Generate an embedding vector via Gemini API if GEMINI_API_KEY is configured."""
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        return None, "not_configured"

    endpoint = (
        f"https://generativelanguage.googleapis.com/v1beta/models/"
        f"{EMBEDDING_MODEL}:embedContent?key={api_key}"
    )
    payload = {
        "model": f"models/{EMBEDDING_MODEL}",
        "content": {"parts": [{"text": text}]},
    }

    try:
        with httpx.Client(timeout=GEMINI_TIMEOUT, trust_env=False) as client:
            resp = client.post(endpoint, json=payload)
            resp.raise_for_status()
            values = resp.json().get("embedding", {}).get("values")
            if isinstance(values, list) and values:
                return values, "gemini"
            return None, "empty_embedding"
    except (httpx.HTTPError, ValueError) as exc:
        return None, f"error:{type(exc).__name__}"
