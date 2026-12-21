import ipaddress
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlparse

from app.services.website_scanner import URL_SHORTENERS, detect_lookalike_domain


TRUSTED_OAUTH_PROVIDERS = {
    "accounts.google.com": "Google",
    "login.microsoftonline.com": "Microsoft",
    "login.live.com": "Microsoft",
    "appleid.apple.com": "Apple",
    "github.com": "GitHub",
    "www.facebook.com": "Facebook",
    "discord.com": "Discord",
    "slack.com": "Slack",
    "www.linkedin.com": "LinkedIn",
}

SENSITIVE_OAUTH_SCOPES = {
    "mail",
    "gmail",
    "drive",
    "contacts",
    "calendar",
    "admin",
    "repo",
    "delete",
    "offline_access",
    "write",
    "files",
    "user.readwrite",
}

FLOW_GUIDE = [
    {
        "type": "Legitimate OAuth authorization flow",
        "summary": "Hosted on the official provider domain (such as accounts.google.com) over HTTPS, showing the app name and requested permissions before redirecting back to the app.",
    },
    {
        "type": "Suspicious third-party authorization request",
        "summary": "Uses a real provider or OAuth structure, but requests overly broad scopes, lacks a state parameter, or redirects to an insecure HTTP, IP-based, or shortened redirect_uri.",
    },
    {
        "type": "Fake login page attempting credential theft",
        "summary": "Mimics a trusted brand (lookalike domain, Punycode, or brand name in a subdomain/path) to trick you into typing your password directly on an attacker-controlled site.",
    },
]


def _is_ip(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def analyze_login_or_oauth_url(url: str) -> dict:
    """Analyze a login or OAuth authorization URL without collecting credentials or fetching the page."""
    raw_url = url.strip()
    scanned_at = datetime.now(timezone.utc).isoformat()

    if not raw_url or len(raw_url) > 2048:
        return {"success": False, "error": "Please enter a valid URL (max 2048 characters)."}

    parsed = urlparse(raw_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return {"success": False, "error": "Only valid HTTP and HTTPS URLs are supported."}

    if parsed.username or parsed.password:
        return {"success": False, "error": "URLs containing embedded credentials are not allowed."}

    hostname = parsed.hostname.rstrip(".").lower()
    query = parse_qs(parsed.query)
    findings = []
    recommendations = []

    # 1. HTTPS check
    https_enabled = parsed.scheme == "https"
    if not https_enabled:
        findings.append({
            "name": "Unencrypted HTTP login or authorization page",
            "severity": "high",
            "description": "The page uses HTTP instead of HTTPS. Credentials or tokens sent here can be intercepted.",
        })
        recommendations.append("Do not sign in or authorize apps on an unencrypted HTTP page.")
    else:
        findings.append({
            "name": "HTTPS enabled",
            "severity": "info",
            "description": "The URL uses HTTPS encryption.",
        })

    # 2. IP / URL shortener / Punycode / Lookalike checks
    if _is_ip(hostname):
        findings.append({
            "name": "Raw IP address login URL",
            "severity": "high",
            "description": "Legitimate login and OAuth providers use verified domain names, not raw IP addresses.",
        })
        recommendations.append("Never enter passwords on a login page hosted at a raw IP address.")

    if hostname in URL_SHORTENERS:
        findings.append({
            "name": "Shortened login URL",
            "severity": "high",
            "description": f"{hostname} hides the real login destination. Attackers use shorteners to disguise phishing links.",
        })
        recommendations.append("Inspect the full destination URL before clicking a shortened sign-in link.")

    if any(lbl.startswith("xn--") for lbl in hostname.split(".")):
        findings.append({
            "name": "Punycode lookalike risk",
            "severity": "medium",
            "description": "The domain uses Punycode (xn--), which can disguise lookalike characters.",
        })

    lookalike_hits = detect_lookalike_domain(hostname)
    findings.extend(lookalike_hits)
    if lookalike_hits:
        recommendations.append("This domain resembles a major brand without being official. Close it and navigate to the official site manually.")

    # 3. Fake Google / provider sign-in indicators
    lower_url = raw_url.lower()
    trusted_provider = TRUSTED_OAUTH_PROVIDERS.get(hostname)
    if not trusted_provider and ("accounts.google" in lower_url or "signin" in lower_url and "google" in lower_url):
        if hostname != "accounts.google.com":
            findings.append({
                "name": "Fake Google sign-in indicator",
                "severity": "high",
                "description": f"The URL references Google sign-in on '{hostname}', which is not Google's official sign-in host (accounts.google.com).",
            })
            recommendations.append("Real Google Sign-In pages are always hosted on accounts.google.com.")

    # 4. OAuth parameter analysis
    redirect_uri = query.get("redirect_uri", [None])[0]
    client_id = query.get("client_id", [None])[0]
    scope_raw = query.get("scope", [""])[0]
    response_type = query.get("response_type", [None])[0]
    state_param = query.get("state", [None])[0]

    is_oauth_flow = bool(redirect_uri or (client_id and response_type))
    scopes = [s.strip() for s in scope_raw.replace(",", " ").split() if s.strip()]
    sensitive_scopes = [
        s for s in scopes
        if any(kw in s.lower() for kw in SENSITIVE_OAUTH_SCOPES)
    ]

    if is_oauth_flow:
        findings.append({
            "name": "OAuth authorization parameters detected",
            "severity": "info",
            "description": "This URL initiates an OAuth authorization request. OAuth itself is a standard protocol and not a sign of compromise.",
        })

        if not state_param:
            findings.append({
                "name": "Missing OAuth state parameter",
                "severity": "medium",
                "description": "No 'state' parameter was found. The state parameter helps protect against CSRF login attacks.",
            })
            recommendations.append("Be cautious with third-party logins that omit standard OAuth CSRF protections.")

        if sensitive_scopes:
            findings.append({
                "name": "Sensitive OAuth permissions requested",
                "severity": "medium",
                "description": f"The request asks for broad or sensitive scopes: {', '.join(sensitive_scopes[:6])}.",
            })
            recommendations.append("Review the requested permissions on the consent screen and deny access if the app does not need them.")

        if redirect_uri:
            redir_parsed = urlparse(redirect_uri)
            redir_host = (redir_parsed.hostname or "").lower()

            if redir_parsed.scheme == "http" and redir_host not in ("localhost", "127.0.0.1"):
                findings.append({
                    "name": "Insecure HTTP OAuth redirect_uri",
                    "severity": "high",
                    "description": f"The OAuth redirect_uri ({redirect_uri}) uses unencrypted HTTP, exposing authorization codes or tokens.",
                })
                recommendations.append("Do not authorize an app whose redirect_uri uses unencrypted HTTP.")

            if redir_host and _is_ip(redir_host) and redir_host != "127.0.0.1":
                findings.append({
                    "name": "IP-based OAuth redirect_uri",
                    "severity": "high",
                    "description": f"The OAuth flow redirects to a raw IP address ({redir_host}) instead of a verified domain.",
                })

            if redir_host in URL_SHORTENERS:
                findings.append({
                    "name": "URL shortener used in redirect_uri",
                    "severity": "high",
                    "description": "The OAuth redirect_uri points to a URL shortener, which is unusual and risky.",
                })

            if redir_host and trusted_provider and redir_host != hostname:
                findings.append({
                    "name": f"Third-party redirect destination ({redir_host})",
                    "severity": "info",
                    "description": f"{trusted_provider} will redirect back to '{redir_host}' after you approve access. Make sure you trust '{redir_host}'.",
                })

    # 5. Classification
    has_phishing_signal = bool(lookalike_hits) or any(
        f["name"] in {
            "Raw IP address login URL",
            "Shortened login URL",
            "Fake Google sign-in indicator",
        }
        for f in findings
    )
    has_high_or_medium = any(f["severity"] in ("high", "medium") for f in findings)

    if has_phishing_signal or (not https_enabled and not is_oauth_flow):
        classification = "suspected_credential_phishing"
        classification_label = "Suspected Fake Login / Credential Phishing"
        risk_level = "high"
    elif is_oauth_flow and has_high_or_medium:
        classification = "suspicious_oauth_request"
        classification_label = "Suspicious Third-Party Authorization Request"
        risk_level = "caution"
    elif is_oauth_flow and trusted_provider:
        classification = "legitimate_oauth_flow"
        classification_label = f"Recognized {trusted_provider} OAuth Flow — Verify App & Scopes"
        risk_level = "none_detected"
    elif is_oauth_flow:
        classification = "oauth_unverified_provider"
        classification_label = "OAuth Flow on Unrecognized Provider — Verify Carefully"
        risk_level = "caution"
    else:
        classification = "standard_login_page"
        classification_label = "No Phishing Indicators Detected"
        risk_level = "none_detected"

    if not recommendations:
        recommendations.append("Always verify the exact domain in your browser address bar before signing in.")

    return {
        "success": True,
        "analyzed_url": raw_url,
        "hostname": hostname,
        "https_enabled": https_enabled,
        "trusted_provider": trusted_provider,
        "is_oauth_flow": is_oauth_flow,
        "oauth_details": {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": response_type,
            "has_state": bool(state_param),
            "scopes": scopes,
            "sensitive_scopes": sensitive_scopes,
        } if is_oauth_flow else None,
        "classification": classification,
        "classification_label": classification_label,
        "risk_level": risk_level,
        "scanned_at": scanned_at,
        "findings": findings,
        "recommendations": list(dict.fromkeys(recommendations)),
        "flow_guide": FLOW_GUIDE,
        "limitations": [
            "CyberShield never asks for, collects, or stores passwords.",
            "This inspects the login or OAuth URL structure without executing the page.",
            "A recognized OAuth domain does not guarantee the third-party app requesting access is trustworthy.",
        ],
    }
