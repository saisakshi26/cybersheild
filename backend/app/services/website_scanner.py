import base64
import ipaddress
import os
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

import certifi
import httpx


TIMEOUT = 10
THREAT_INTEL_TIMEOUT = 5
MAX_REDIRECTS = 5

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS",
    "content-security-policy": "Content Security Policy",
    "x-content-type-options": "X-Content-Type-Options",
    "x-frame-options": "X-Frame-Options",
    "referrer-policy": "Referrer Policy",
}

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rb.gy",
    "cutt.ly",
    "shorturl.at",
    "rebrand.ly",
    "tiny.cc",
}

SUSPICIOUS_TLDS = {
    ".cc",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".xyz",
    ".top",
    ".click",
    ".work",
    ".icu",
    ".vip",
    ".zip",
    ".mov",
}

SENSITIVE_URL_KEYWORDS = {
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "secure",
    "account",
    "update",
    "banking",
    "wallet",
    "confirm",
    "password",
    "credential",
    "oauth",
}

PROTECTED_BRANDS = {
    "google": "google.com",
    "microsoft": "microsoft.com",
    "apple": "apple.com",
    "amazon": "amazon.com",
    "paypal": "paypal.com",
    "netflix": "netflix.com",
    "instagram": "instagram.com",
    "facebook": "facebook.com",
    "github": "github.com",
    "linkedin": "linkedin.com",
    "chase": "chase.com",
    "wellsfargo": "wellsfargo.com",
    "bankofamerica": "bankofamerica.com",
    "hdfcbank": "hdfcbank.com",
    "icicibank": "icicibank.com",
}


def validate_public_url(url: str):
    """Validate URL format and reject non-public IP destinations."""

    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are supported.")

    if not parsed.hostname:
        raise ValueError("Invalid website URL.")

    if parsed.username or parsed.password:
        raise ValueError("URLs containing credentials are not allowed.")

    hostname = parsed.hostname.rstrip(".").lower()

    if hostname == "localhost" or hostname.endswith(".localhost"):
        raise ValueError("Localhost addresses are not allowed.")

    try:
        addresses = {
            item[4][0]
            for item in socket.getaddrinfo(
                hostname,
                parsed.port or (443 if parsed.scheme == "https" else 80),
                type=socket.SOCK_STREAM,
            )
        }
    except socket.gaierror:
        raise ValueError("Unable to resolve website hostname.")

    if not addresses:
        raise ValueError("No IP address found for this website.")

    for address in addresses:
        ip = ipaddress.ip_address(address)

        if not ip.is_global:
            raise ValueError("Private or non-public network destinations are blocked.")

    return parsed


def _levenshtein(a: str, b: str) -> int:
    """Compute Levenshtein edit distance between two short strings."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)

    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _normalize_homoglyphs(label: str) -> str:
    return (
        label.replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("5", "s")
        .replace("rn", "m")
        .replace("vv", "w")
    )


def analyze_url_patterns(parsed, raw_url: str) -> tuple[list[dict], list[str], dict]:
    """Inspect URL structure for phishing, shortener, and suspicious domain patterns."""
    findings = []
    recommendations = []
    hostname = (parsed.hostname or "").rstrip(".").lower()
    labels = [lbl for lbl in hostname.split(".") if lbl]

    is_ip = False
    try:
        ipaddress.ip_address(hostname)
        is_ip = True
    except ValueError:
        is_ip = False

    if is_ip:
        findings.append({
            "name": "Direct IP address URL",
            "severity": "high",
            "description": "The URL uses a raw IP address instead of a domain name, which is common in phishing and malicious links.",
        })
        recommendations.append("Avoid entering credentials or personal data on websites addressed only by an IP address.")

    if any(lbl.startswith("xn--") for lbl in labels):
        findings.append({
            "name": "Internationalized (Punycode) domain",
            "severity": "medium",
            "description": "The domain uses Punycode (xn--), which can occasionally be used for homograph lookalike attacks.",
        })
        recommendations.append("Verify the exact spelling of the domain before trusting it.")

    is_shortener = hostname in URL_SHORTENERS
    if is_shortener:
        findings.append({
            "name": "URL shortener detected",
            "severity": "medium",
            "description": f"{hostname} is a URL shortening service that hides the true destination until followed.",
        })
        recommendations.append("Always inspect the final resolved URL before interacting with shortened links.")

    if len(labels) > 4:
        findings.append({
            "name": "Excessive subdomains",
            "severity": "medium",
            "description": f"The hostname has {len(labels)} domain levels, which can be used to disguise the real domain.",
        })

    if len(raw_url) > 120:
        findings.append({
            "name": "Unusually long URL",
            "severity": "low",
            "description": "The URL is unusually long, which can hide tracking parameters or deceptive paths.",
        })

    for tld in SUSPICIOUS_TLDS:
        if hostname.endswith(tld):
            findings.append({
                "name": f"High-abuse top-level domain ({tld})",
                "severity": "low",
                "description": f"Domains ending in {tld} are frequently abused in spam and phishing campaigns.",
            })
            break

    lower_url = raw_url.lower()
    matched_keywords = sorted(kw for kw in SENSITIVE_URL_KEYWORDS if kw in lower_url)
    if matched_keywords and parsed.scheme != "https":
        findings.append({
            "name": "Sensitive action keyword over unencrypted HTTP",
            "severity": "high",
            "description": f"The URL contains sensitive keywords ({', '.join(matched_keywords[:4])}) without HTTPS encryption.",
        })
        recommendations.append("Never enter login credentials or account details on an HTTP (non-HTTPS) page.")

    lookalike_hits = detect_lookalike_domain(hostname)
    for hit in lookalike_hits:
        findings.append(hit)
        recommendations.append("Verify you are on the official website by typing the known domain directly in your browser.")

    indicators = {
        "is_ip_address": is_ip,
        "is_url_shortener": is_shortener,
        "subdomain_count": len(labels),
        "sensitive_keywords": matched_keywords,
        "lookalike_detected": len(lookalike_hits) > 0,
    }
    return findings, recommendations, indicators


def detect_lookalike_domain(hostname: str) -> list[dict]:
    """Detect potential typosquatting or brand-impersonating hostnames."""
    hits = []
    if not hostname or "." not in hostname:
        return hits

    labels = [lbl for lbl in hostname.split(".") if lbl]
    sld = labels[-2] if len(labels) >= 2 else labels[0]
    normalized_sld = _normalize_homoglyphs(sld)

    for brand, official_domain in PROTECTED_BRANDS.items():
        if hostname == official_domain or hostname.endswith("." + official_domain):
            continue

        # Brand appears inside a non-official domain or subdomain (e.g. paypal-verify.xyz or google.com.evil.tk)
        if brand in hostname:
            hits.append({
                "name": f"Possible brand impersonation ({brand})",
                "severity": "high",
                "description": f"The hostname '{hostname}' contains '{brand}' but is not the official {official_domain} domain.",
            })
            continue

        # Check edit distance on second-level domain (e.g. g00gle, paypa1, micros0ft)
        dist_raw = _levenshtein(sld, brand)
        dist_norm = _levenshtein(normalized_sld, brand)
        min_dist = min(dist_raw, dist_norm)
        if len(brand) >= 5 and 0 < min_dist <= 2:
            hits.append({
                "name": f"Possible typosquatting ({official_domain})",
                "severity": "high",
                "description": f"The domain '{hostname}' closely resembles the official domain '{official_domain}'.",
            })
        elif len(brand) >= 5 and min_dist == 0 and sld != brand:
            hits.append({
                "name": f"Homoglyph lookalike domain ({official_domain})",
                "severity": "high",
                "description": f"The domain '{hostname}' uses lookalike characters resembling '{official_domain}'.",
            })

    return hits


def check_google_safe_browsing(url: str) -> dict:
    """Query Google Safe Browsing v4 if GOOGLE_SAFE_BROWSING_API_KEY is configured."""
    api_key = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
    if not api_key:
        return {"status": "not_configured", "threats": []}

    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
    payload = {
        "client": {"clientId": "cybershield", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }

    try:
        with httpx.Client(timeout=THREAT_INTEL_TIMEOUT, trust_env=False) as client:
            resp = client.post(endpoint, json=payload)
            resp.raise_for_status()
            data = resp.json()
            matches = data.get("matches", [])
            return {
                "status": "checked",
                "threats": [m.get("threatType", "UNKNOWN") for m in matches],
            }
    except (httpx.HTTPError, ValueError) as exc:
        return {"status": "error", "error": type(exc).__name__, "threats": []}


def check_virustotal_url(url: str) -> dict:
    """Query VirusTotal URL report if VIRUSTOTAL_API_KEY is configured."""
    api_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    if not api_key:
        return {"status": "not_configured"}

    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"

    try:
        with httpx.Client(timeout=THREAT_INTEL_TIMEOUT, trust_env=False) as client:
            resp = client.get(endpoint, headers={"x-apikey": api_key})
            if resp.status_code == 404:
                return {"status": "not_in_database"}
            resp.raise_for_status()
            stats = (
                resp.json()
                .get("data", {})
                .get("attributes", {})
                .get("last_analysis_stats", {})
            )
            return {
                "status": "checked",
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
            }
    except (httpx.HTTPError, ValueError) as exc:
        return {"status": "error", "error": type(exc).__name__}


def inspect_tls_certificate(hostname: str, port: int = 443) -> tuple[dict | None, list[dict]]:
    """Retrieve live TLS certificate metadata and check expiry/protocol version."""
    findings: list[dict] = []
    ctx = ssl.create_default_context(cafile=certifi.where())
    try:
        with socket.create_connection((hostname, port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert() or {}
                tls_version = ssock.version() or "Unknown"
    except (OSError, ssl.SSLError, ValueError):
        return None, findings

    issuer_dict = {k: v for part in cert.get("issuer", ()) for k, v in part}
    subject_dict = {k: v for part in cert.get("subject", ()) for k, v in part}
    not_after_raw = cert.get("notAfter")
    days_remaining = None
    valid_until = None

    if not_after_raw:
        try:
            expiry = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            valid_until = expiry.isoformat()
            days_remaining = (expiry - datetime.now(timezone.utc)).days
            if days_remaining < 0:
                findings.append({
                    "name": "Expired TLS certificate",
                    "severity": "high",
                    "description": f"The TLS certificate expired {abs(days_remaining)} day(s) ago.",
                })
            elif days_remaining <= 14:
                findings.append({
                    "name": "TLS certificate expiring soon",
                    "severity": "medium",
                    "description": f"The TLS certificate expires in {days_remaining} day(s).",
                })
        except ValueError:
            pass

    if tls_version in {"TLSv1", "TLSv1.1"}:
        findings.append({
            "name": f"Outdated TLS protocol ({tls_version})",
            "severity": "medium",
            "description": f"The server negotiated {tls_version}, which is deprecated.",
        })

    cert_info = {
        "tls_version": tls_version,
        "issuer": issuer_dict.get("organizationName") or issuer_dict.get("commonName") or "Unknown",
        "subject": subject_dict.get("commonName") or hostname,
        "valid_until": valid_until,
        "days_remaining": days_remaining,
    }
    return cert_info, findings


def calculate_website_risk(findings: list[dict], confirmed_threat: bool) -> tuple[int, str, str]:
    """Calculate deterministic security score, risk level key, and human label."""
    penalties = {"critical": 45, "high": 20, "medium": 10, "low": 3, "info": 0}
    score = 100
    has_high = False
    has_medium = False

    for f in findings:
        sev = f.get("severity", "info").lower()
        score -= penalties.get(sev, 0)
        if sev in ("critical", "high"):
            has_high = True
        elif sev == "medium":
            has_medium = True

    score = max(0, min(100, score))

    if confirmed_threat or score < 30:
        return score, "critical", "Confirmed or Critical Risk"
    if has_high or score < 60:
        return score, "high", "High-Risk Indicators"
    if has_medium or score < 85:
        return score, "caution", "Caution — Suspicious or Incomplete Protections"
    return score, "none_detected", "No Known Threats Detected"


def scan_website(url: str):
    """Perform HTTP/HTTPS, security-header, URL-pattern, lookalike, and optional threat-intel checks."""

    findings = []
    recommendations = []
    redirect_history = []
    scanned_at = datetime.now(timezone.utc).isoformat()
    current_url = url.strip()

    try:
        for redirect_count in range(MAX_REDIRECTS + 1):
            parsed = validate_public_url(current_url)

            with httpx.Client(
                timeout=TIMEOUT,
                follow_redirects=False,
                verify=True,
                trust_env=False,
            ) as client:
                response = client.get(
                    current_url,
                    headers={"User-Agent": "CyberShield-WebsiteScanner/1.0"},
                )

            if response.is_redirect:
                location = response.headers.get("location")

                if not location:
                    raise ValueError("Redirect response has no destination.")

                if redirect_count == MAX_REDIRECTS:
                    raise ValueError("Maximum redirect limit reached.")

                next_url = urljoin(current_url, location)
                validate_public_url(next_url)

                redirect_history.append({
                    "from": current_url,
                    "to": next_url,
                })

                current_url = next_url
                continue

            status_code = response.status_code
            final_url = current_url
            headers = response.headers
            break
        else:
            raise ValueError("Unable to complete website request.")

        # URL & domain pattern analysis on initial and final URL
        initial_parsed = urlparse(url.strip())
        pattern_findings, pattern_recs, url_indicators = analyze_url_patterns(
            initial_parsed, url.strip()
        )
        findings.extend(pattern_findings)
        recommendations.extend(pattern_recs)

        if final_url != url.strip():
            final_findings, final_recs, _ = analyze_url_patterns(parsed, final_url)
            existing_names = {f["name"] for f in findings}
            for f in final_findings:
                if f["name"] not in existing_names:
                    findings.append(f)
            recommendations.extend(final_recs)

            initial_host = (initial_parsed.hostname or "").lower()
            final_host = (parsed.hostname or "").lower()
            if initial_host and final_host and initial_host != final_host:
                findings.append({
                    "name": "Cross-domain redirect",
                    "severity": "medium",
                    "description": f"The URL redirected from {initial_host} to a different domain ({final_host}).",
                })

        # HTTPS & live TLS certificate check
        tls_certificate = None
        if parsed.scheme == "https":
            findings.append({
                "name": "HTTPS enabled",
                "severity": "info",
                "description": "The final website connection uses HTTPS.",
            })
            tls_certificate, cert_findings = inspect_tls_certificate(
                parsed.hostname.rstrip("."),
                parsed.port or 443,
            )
            findings.extend(cert_findings)
        else:
            findings.append({
                "name": "HTTPS not enabled",
                "severity": "high",
                "description": "The website was accessed using unencrypted HTTP.",
            })
            recommendations.append(
                "Use HTTPS to protect data transmitted between users and the website."
            )

        # HTTP response check
        findings.append({
            "name": "HTTP response",
            "severity": "info",
            "description": f"The website returned HTTP {status_code}.",
        })

        # Security headers
        present_headers = []
        missing_headers = []
        for header, label in SECURITY_HEADERS.items():
            if header in headers:
                present_headers.append(label)
                findings.append({
                    "name": f"{label} present",
                    "severity": "info",
                    "description": f"The {label} header was detected.",
                })
            else:
                missing_headers.append(label)
                findings.append({
                    "name": f"{label} missing",
                    "severity": "low",
                    "description": f"The {label} header was not detected.",
                })
                recommendations.append(
                    f"Review and configure the {label} security header."
                )

        # Optional threat intelligence integrations
        gsb = check_google_safe_browsing(final_url)
        vt = check_virustotal_url(final_url)
        confirmed_threat = False

        if gsb.get("threats"):
            confirmed_threat = True
            findings.append({
                "name": "Google Safe Browsing threat match",
                "severity": "critical",
                "description": f"Flagged by Google Safe Browsing: {', '.join(gsb['threats'])}.",
            })
            recommendations.append("Do not visit or enter any information on this website.")

        if vt.get("status") == "checked":
            malicious = vt.get("malicious", 0)
            suspicious = vt.get("suspicious", 0)
            if malicious > 0:
                confirmed_threat = True
                findings.append({
                    "name": "VirusTotal malicious detection",
                    "severity": "critical",
                    "description": f"{malicious} VirusTotal engine(s) flagged this URL as malicious.",
                })
                recommendations.append("Avoid opening this URL and run a malware check if you already visited it.")
            elif suspicious > 0:
                findings.append({
                    "name": "VirusTotal suspicious detection",
                    "severity": "high",
                    "description": f"{suspicious} VirusTotal engine(s) flagged this URL as suspicious.",
                })

        # Deduplicate recommendations while preserving order
        deduped_recommendations = list(dict.fromkeys(recommendations))
        security_score, risk_level, risk_label = calculate_website_risk(
            findings, confirmed_threat
        )
        detection_reasons = [
            f["name"]
            for f in findings
            if f.get("severity") in ("critical", "high", "medium", "low")
        ]

        return {
            "success": True,
            "requested_url": url,
            "final_url": final_url,
            "scanned_at": scanned_at,
            "http_status": status_code,
            "redirect_count": len(redirect_history),
            "redirect_history": redirect_history,
            "https_enabled": parsed.scheme == "https",
            "tls_verified": parsed.scheme == "https",
            "tls_certificate": tls_certificate,
            "security_score": security_score,
            "risk_level": risk_level,
            "risk_label": risk_label,
            "detection_reasons": detection_reasons,
            "security_indicators": {
                **url_indicators,
                "present_headers": present_headers,
                "missing_headers": missing_headers,
            },
            "threat_intelligence": {
                "google_safe_browsing": gsb,
                "virustotal": vt,
            },
            "findings": findings,
            "recommendations": deduped_recommendations,
            "limitations": [
                "No detection does not guarantee a website is completely safe.",
                "TLS verification confirms the connection certificate was accepted; it does not prove domain trustworthiness.",
                "External threat intelligence requires API keys configured on the server.",
            ],
        }

    except (ValueError, httpx.HTTPError, OSError) as error:
        return {
            "success": False,
            "requested_url": url,
            "scanned_at": scanned_at,
            "error": str(error),
            "findings": findings,
            "recommendations": recommendations,
        }
