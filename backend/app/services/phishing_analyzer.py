import ipaddress
import re
from datetime import datetime, timezone
from urllib.parse import urlparse

from app.services.data_protection import _mask_email
from app.services.website_scanner import (
    SUSPICIOUS_TLDS,
    URL_SHORTENERS,
    detect_lookalike_domain,
)


URL_EXTRACT_RE = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)
EMAIL_EXTRACT_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")

URGENCY_PHRASES = [
    "urgent",
    "final warning",
    "action required",
    "account suspended",
    "suspended",
    "restricted access",
    "unusual activity",
    "verify your account",
    "verify immediately",
    "within 24 hours",
    "confirm your",
    "click below",
    "expires today",
    "unauthorized login",
]

CREDENTIAL_OR_PAYMENT_CUES = [
    "password",
    "recovery details",
    "one-time password",
    "otp",
    "pin code",
    "credit card",
    "cvv",
    "gift card",
    "wire transfer",
    "bank account",
    "ssn",
    "social security",
]


def _is_ip_host(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def analyze_suspicious_message(text: str, sender: str | None = None, reply_to: str | None = None) -> dict:
    """Analyze a suspicious email, SMS, or message for phishing indicators without storing raw personal details."""
    raw = text.strip()
    if not raw:
        return {"success": False, "error": "Please paste message content to analyze."}
    if len(raw) > 50_000:
        return {"success": False, "error": "Message exceeds the 50,000-character limit."}

    scanned_at = datetime.now(timezone.utc).isoformat()
    lower_text = raw.lower()
    findings: list[dict] = []
    recommendations: list[str] = []

    # 1. Sender vs Reply-To mismatch check (from inputs or inline headers)
    from_match = sender.strip() if sender and sender.strip() else None
    reply_match = reply_to.strip() if reply_to and reply_to.strip() else None

    if not from_match:
        m = re.search(r"^from:\s*(.+)$", raw, re.IGNORECASE | re.MULTILINE)
        if m:
            from_match = m.group(1).strip()
    if not reply_match:
        m = re.search(r"^reply-to:\s*(.+)$", raw, re.IGNORECASE | re.MULTILINE)
        if m:
            reply_match = m.group(1).strip()

    from_domains = EMAIL_EXTRACT_RE.findall(from_match or "")
    reply_domains = EMAIL_EXTRACT_RE.findall(reply_match or "")

    if from_domains and reply_domains and from_domains[0].lower() != reply_domains[0].lower():
        findings.append({
            "name": "Sender and Reply-To domain mismatch",
            "severity": "high",
            "description": f"The From domain ({from_domains[0].lower()}) differs from Reply-To ({reply_domains[0].lower()}), a common spoofing sign.",
        })
        recommendations.append("Do not reply to this message; verify the sender via an official website or phone number.")

    if from_domains:
        sender_lookalikes = detect_lookalike_domain(from_domains[0].lower())
        findings.extend(sender_lookalikes)

    # 2. Urgency / social engineering cues
    matched_urgency = [p for p in URGENCY_PHRASES if p in lower_text]
    if matched_urgency:
        findings.append({
            "name": f"Urgent or threatening pressure tactics ({len(matched_urgency)})",
            "severity": "high" if len(matched_urgency) >= 2 else "medium",
            "description": f"Message uses pressure phrases: {', '.join(matched_urgency[:5])}.",
        })
        recommendations.append("Treat urgent threats of account suspension or restricted access as a red flag.")

    # 3. Credential / payment solicitation cues
    matched_creds = [c for c in CREDENTIAL_OR_PAYMENT_CUES if c in lower_text]
    if matched_creds:
        findings.append({
            "name": "Requests sensitive credentials or payment info",
            "severity": "high",
            "description": f"Message mentions sensitive items: {', '.join(matched_creds[:5])}.",
        })
        recommendations.append("Legitimate organizations will never ask for your password, OTP, or PIN via email or text.")

    # 4. Extract & inspect embedded links
    raw_urls = list(dict.fromkeys(URL_EXTRACT_RE.findall(raw)))
    extracted_links: list[dict] = []

    for link in raw_urls[:20]:
        cleaned = link.rstrip(".,;:!?")
        parsed = urlparse(cleaned)
        host = (parsed.hostname or "").rstrip(".").lower()
        link_flags: list[str] = []

        if parsed.scheme == "http":
            link_flags.append("Unencrypted HTTP")
        if host and _is_ip_host(host):
            link_flags.append("Raw IP address host")
        if host in URL_SHORTENERS:
            link_flags.append("URL shortener")
        if any(lbl.startswith("xn--") for lbl in host.split(".")):
            link_flags.append("Punycode (xn--)")
        if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS) or host.endswith(".example"):
            link_flags.append("Unverified or high-abuse TLD")
        lookalikes = detect_lookalike_domain(host)
        for lk in lookalikes:
            link_flags.append(lk["name"])

        if link_flags:
            findings.append({
                "name": f"Suspicious link detected ({host or cleaned})",
                "severity": "high" if (lookalikes or parsed.scheme == "http" or _is_ip_host(host)) else "medium",
                "description": f"Link '{cleaned}' triggered: {', '.join(link_flags)}.",
            })

        extracted_links.append({
            "url": cleaned,
            "hostname": host,
            "flags": link_flags,
        })

    if extracted_links and not any(l["flags"] for l in extracted_links):
        findings.append({
            "name": f"Links extracted ({len(extracted_links)})",
            "severity": "info",
            "description": "No URL shortener or lookalike patterns matched locally, though you should still verify the domain before clicking.",
        })

    if not findings:
        findings.append({
            "name": "No common phishing indicators matched",
            "severity": "info",
            "description": "No urgency tactics, credential requests, or suspicious link patterns were matched.",
        })

    # Score & risk level
    penalties = {"critical": 45, "high": 25, "medium": 12, "low": 4, "info": 0}
    score = 100
    for f in findings:
        score -= penalties.get(f.get("severity", "info"), 0)
    score = max(0, min(100, score))

    has_high = any(f.get("severity") in ("critical", "high") for f in findings)
    has_medium = any(f.get("severity") == "medium" for f in findings)

    if has_high or score < 60:
        risk_level = "high"
        risk_label = "High Phishing Risk"
    elif has_medium or score < 85:
        risk_level = "caution"
        risk_label = "Suspicious Message — Verify Sender"
    else:
        risk_level = "none_detected"
        risk_label = "No Obvious Phishing Indicators"

    if not recommendations:
        recommendations.append("Always open official websites via your bookmarks instead of clicking links inside messages.")

    masked_sender = _mask_email(from_match) if (from_match and "@" in from_match and " " not in from_match) else None

    return {
        "success": True,
        "scanned_at": scanned_at,
        "sender_masked": masked_sender,
        "security_score": score,
        "risk_level": risk_level,
        "risk_label": risk_label,
        "extracted_links": extracted_links,
        "findings": findings,
        "recommendations": list(dict.fromkeys(recommendations)),
        "limitations": [
            "CyberShield analyzes message text in memory and does not store full email bodies in scan reports.",
            "Sophisticated phishing from compromised legitimate accounts may not trigger heuristic keywords.",
        ],
    }
