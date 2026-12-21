import os
import re
from datetime import datetime, timezone

import certifi
import dns.exception
import dns.resolver
import httpx


HIBP_TIMEOUT = 6
MAX_TEXT_LENGTH = 100_000

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE_RE = re.compile(r"(?<!\d)(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{3}\)?[\s.-]?)\d{3}[\s.-]?\d{4}(?!\d)")
CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
SECRET_PATTERNS = {
    "Google API Key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    "GitHub Token": re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{30,}\b"),
    "OpenAI / Stripe-style Secret Key": re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    "AWS Access Key ID": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "Private Key Header": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
}


def _mask_email(email: str) -> str:
    local, _, domain = email.partition("@")
    if len(local) <= 2:
        masked_local = local[0] + "*" * max(1, len(local) - 1)
    else:
        masked_local = local[0] + "***" + local[-1]
    return f"{masked_local}@{domain}"


def _mask_secret(value: str) -> str:
    if len(value) <= 8:
        return "****"
    return f"{value[:4]}...{value[-4:]}"


def _luhn_valid(digits: str) -> bool:
    nums = [int(d) for d in digits]
    checksum = 0
    parity = len(nums) % 2
    for idx, n in enumerate(nums):
        if idx % 2 == parity:
            n *= 2
            if n > 9:
                n -= 9
        checksum += n
    return checksum % 10 == 0


def _check_email_domain_dns(domain: str) -> tuple[list[dict], list[str]]:
    """Inspect MX, SPF, and DMARC DNS records for the email domain."""
    findings = []
    recommendations = []
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 3.0

    try:
        mx_records = resolver.resolve(domain, "MX")
        findings.append({
            "name": f"Email domain MX records found ({len(mx_records)})",
            "severity": "info",
            "description": f"The domain '{domain}' has active mail-exchange (MX) DNS records.",
        })
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.exception.Timeout, dns.resolver.NoNameservers):
        findings.append({
            "name": "No MX mail records found for domain",
            "severity": "medium",
            "description": f"The domain '{domain}' did not return mail-exchange (MX) records (it may be a test/reserved domain or not configured to receive email).",
        })

    has_spf = False
    try:
        for rdata in resolver.resolve(domain, "TXT"):
            txt = "".join(part.decode("utf-8", errors="ignore") for part in rdata.strings)
            if txt.lower().startswith("v=spf1"):
                has_spf = True
                break
    except (dns.exception.DNSException, ValueError):
        pass

    if has_spf:
        findings.append({
            "name": "SPF anti-spoofing record present",
            "severity": "info",
            "description": f"'{domain}' publishes an SPF record to help prevent unauthorized senders from spoofing it.",
        })
    else:
        findings.append({
            "name": "SPF record not detected",
            "severity": "low",
            "description": f"No SPF record was found for '{domain}'.",
        })

    has_dmarc = False
    try:
        for rdata in resolver.resolve(f"_dmarc.{domain}", "TXT"):
            txt = "".join(part.decode("utf-8", errors="ignore") for part in rdata.strings)
            if txt.lower().startswith("v=dmarc1"):
                has_dmarc = True
                break
    except (dns.exception.DNSException, ValueError):
        pass

    if has_dmarc:
        findings.append({
            "name": "DMARC policy present",
            "severity": "info",
            "description": f"'{domain}' publishes a DMARC policy to protect against domain impersonation.",
        })
    else:
        findings.append({
            "name": "DMARC policy not detected",
            "severity": "low",
            "description": f"No DMARC policy was found at _dmarc.{domain}.",
        })
        recommendations.append("Be extra cautious of spoofed emails pretending to come from domains without DMARC.")

    return findings, recommendations


def _lookup_xposedornot(email: str) -> dict:
    """Query XposedOrNot public breach-analytics API for websites where an email appeared."""
    endpoint = "https://api.xposedornot.com/v1/breach-analytics"
    headers = {"user-agent": "CyberShield-DataProtection/1.0"}
    with httpx.Client(
        timeout=HIBP_TIMEOUT,
        verify=certifi.where(),
        trust_env=False,
    ) as client:
        resp = client.get(endpoint, params={"email": email}, headers=headers)
        if resp.status_code == 404:
            return {"status": "checked", "provider": "xposedornot", "breach_count": 0, "breaches": []}
        resp.raise_for_status()
        payload = resp.json() or {}
        raw_details = (payload.get("ExposedBreaches") or {}).get("breaches_details") or []
        breaches = [
            {
                "name": item.get("breach") or item.get("domain") or "Unknown site",
                "domain": item.get("domain") or "",
                "breach_date": item.get("xposed_date") or "Unknown",
                "data_classes": [
                    part.strip()
                    for part in str(item.get("xposed_data") or "").split(";")
                    if part.strip()
                ],
                "industry": item.get("industry") or "",
            }
            for item in raw_details
            if isinstance(item, dict)
        ]
        return {
            "status": "checked",
            "provider": "xposedornot",
            "breach_count": len(breaches),
            "breaches": breaches,
        }


def check_email_exposure(email: str, consent_given: bool) -> dict:
    """Check email breach exposure with explicit consent via HIBP (if keyed) or XposedOrNot."""
    if not consent_given:
        return {
            "success": False,
            "error": "Explicit user consent is required before checking an email address.",
        }

    normalized = email.strip().lower()
    if not EMAIL_RE.fullmatch(normalized):
        return {"success": False, "error": "Please enter a valid email address."}

    scanned_at = datetime.now(timezone.utc).isoformat()
    masked_email = _mask_email(normalized)
    domain = normalized.partition("@")[2]
    api_key = os.getenv("HIBP_API_KEY", "").strip()

    findings = []
    recommendations = []

    dns_findings, dns_recs = _check_email_domain_dns(domain)
    findings.extend(dns_findings)
    recommendations.extend(dns_recs)

    breach_status: dict
    try:
        if api_key:
            url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{normalized}?truncateResponse=false"
            headers = {
                "hibp-api-key": api_key,
                "user-agent": "CyberShield-DataProtection/1.0",
            }
            with httpx.Client(timeout=HIBP_TIMEOUT, verify=certifi.where(), trust_env=False) as client:
                resp = client.get(url, headers=headers)
                if resp.status_code == 404:
                    breach_status = {"status": "checked", "provider": "haveibeenpwned", "breach_count": 0, "breaches": []}
                else:
                    resp.raise_for_status()
                    raw_breaches = resp.json()
                    breaches = [
                        {
                            "name": b.get("Name"),
                            "domain": b.get("Domain"),
                            "breach_date": b.get("BreachDate"),
                            "data_classes": b.get("DataClasses", []),
                        }
                        for b in raw_breaches
                    ]
                    breach_status = {
                        "status": "checked",
                        "provider": "haveibeenpwned",
                        "breach_count": len(breaches),
                        "breaches": breaches,
                    }
        else:
            breach_status = _lookup_xposedornot(normalized)

        breaches_found = breach_status.get("breaches") or []
        if breaches_found:
            sample_sites = ", ".join(b.get("name") or b.get("domain") or "Unknown" for b in breaches_found[:5])
            findings.append({
                "name": f"Email exposed in {len(breaches_found)} website breach(es)",
                "severity": "high",
                "description": (
                    f"{masked_email} appeared in {len(breaches_found)} known data breach(es) "
                    f"(including: {sample_sites})."
                ),
            })
            recommendations.extend([
                "Change the password immediately on any breached website listed below and anywhere you reused it.",
                "Enable two-factor authentication (2FA) on your primary email and financial accounts.",
            ])
        else:
            findings.append({
                "name": "No known website breaches returned",
                "severity": "info",
                "description": (
                    f"No public breaches were returned for {masked_email} from "
                    f"{breach_status.get('provider', 'breach intelligence')}."
                ),
            })
            recommendations.append("Continue using unique passwords and 2FA on all accounts.")
    except (httpx.HTTPError, ValueError) as exc:
        breach_status = {"status": "error", "error": type(exc).__name__, "breaches": []}
        findings.append({
            "name": "Breach lookup temporarily unavailable",
            "severity": "info",
            "description": f"Could not reach breach intelligence service ({type(exc).__name__}).",
        })

    breach_count = breach_status.get("breach_count", 0)
    if breach_count > 0:
        risk_level = "high"
        risk_label = f"Exposed in {breach_count} Website Breach(es)"
    elif breach_status.get("status") == "error":
        risk_level = "caution"
        risk_label = "Breach Lookup Unavailable"
    else:
        risk_level = "none_detected"
        risk_label = "No Known Breaches Found"

    return {
        "success": True,
        "check_type": "email_exposure",
        "masked_identifier": masked_email,
        "consent_recorded": True,
        "scanned_at": scanned_at,
        "risk_level": risk_level,
        "risk_label": risk_label,
        "breach_intelligence": breach_status,
        "findings": findings,
        "recommendations": list(dict.fromkeys(recommendations)),
        "limitations": [
            "CyberShield never stores your raw email address in scan logs or breach reports.",
            "Public breach sources only list known disclosed incidents; clean results do not guarantee zero exposure.",
        ],
    }


def scan_text_for_sensitive_data(text: str, consent_given: bool, source_label: str = "Pasted text") -> dict:
    """Scan user-supplied text for exposed PII or secrets and return masked findings only."""
    if not consent_given:
        return {
            "success": False,
            "error": "Explicit user consent is required before inspecting content for personal data.",
        }

    if not text or not text.strip():
        return {"success": False, "error": "Provide text or a file to inspect."}

    if len(text) > MAX_TEXT_LENGTH:
        return {"success": False, "error": "Content exceeds the 100,000-character limit."}

    scanned_at = datetime.now(timezone.utc).isoformat()
    findings = []

    emails = sorted(set(EMAIL_RE.findall(text)))
    if emails:
        findings.append({
            "name": f"Email addresses detected ({len(emails)})",
            "severity": "medium",
            "description": f"Sample (masked): {', '.join(_mask_email(e) for e in emails[:3])}",
        })

    phones = sorted(set(PHONE_RE.findall(text)))
    if phones:
        findings.append({
            "name": f"Phone-like numbers detected ({len(phones)})",
            "severity": "medium",
            "description": f"Detected {len(phones)} phone number pattern(s) (values masked for privacy).",
        })

    card_matches = []
    for raw_card in CARD_RE.findall(text):
        digits = re.sub(r"\D", "", raw_card)
        if 13 <= len(digits) <= 19 and _luhn_valid(digits):
            card_matches.append(f"****-****-****-{digits[-4:]}")
    if card_matches:
        findings.append({
            "name": f"Payment card number pattern(s) detected ({len(card_matches)})",
            "severity": "high",
            "description": f"Luhn-valid card pattern(s) found (masked): {', '.join(card_matches[:3])}",
        })

    for label, pattern in SECRET_PATTERNS.items():
        matches = pattern.findall(text)
        if matches:
            findings.append({
                "name": f"{label} exposed ({len(matches)})",
                "severity": "critical",
                "description": f"Detected {label} pattern (masked): {_mask_secret(matches[0])}",
            })

    if not findings:
        findings.append({
            "name": "No common PII or secret patterns detected",
            "severity": "info",
            "description": "No email, phone, payment card, or API key patterns were matched.",
        })

    has_critical_or_high = any(f["severity"] in ("critical", "high") for f in findings)
    has_medium = any(f["severity"] == "medium" for f in findings)
    risk_level = "high" if has_critical_or_high else "caution" if has_medium else "none_detected"
    risk_label = (
        "High-Risk Sensitive Data Exposed"
        if has_critical_or_high
        else "Personal Data Indicators Found"
        if has_medium
        else "No Common Patterns Detected"
    )

    return {
        "success": True,
        "check_type": "pii_content_scan",
        "source_label": source_label,
        "consent_recorded": True,
        "scanned_at": scanned_at,
        "risk_level": risk_level,
        "risk_label": risk_label,
        "findings": findings,
        "recommendations": [
            "Remove or redact exposed API keys, credentials, and payment numbers before sharing files.",
            "Rotate any API key or token that was accidentally pasted or committed.",
        ],
        "limitations": [
            "Raw text is inspected in memory and never stored in CyberShield's database.",
            "Pattern matching may miss unstructured or non-standard personal identifiers.",
        ],
    }
