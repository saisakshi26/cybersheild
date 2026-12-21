CYBERSECURITY_KNOWLEDGE_BASE = [
    {
        "doc_id": "phishing-fundamentals",
        "topic": "phishing",
        "source_title": "CyberShield Guide: Recognizing Phishing & Social Engineering",
        "source_reference": "CyberShield Verified KB / NIST & CISA Phishing Guidance",
        "content": (
            "Phishing is a social engineering attack where attackers impersonate trusted organizations "
            "(banks, email providers, universities, or delivery services) to trick users into revealing passwords, "
            "one-time codes, or payment details. Common phishing indicators include urgent or threatening language "
            "('account suspended in 24 hours'), mismatched sender domains, links that point to a different domain "
            "than the claimed brand, and login forms hosted on unencrypted HTTP or lookalike domains. "
            "Always verify the exact domain in your browser address bar, avoid clicking login links inside unexpected "
            "messages, and enable phishing-resistant multi-factor authentication (MFA) whenever available."
        ),
    },
    {
        "doc_id": "malware-downloads",
        "topic": "malware",
        "source_title": "CyberShield Guide: Malware & Suspicious Downloads",
        "source_reference": "CyberShield Verified KB / Static File Safety Practices",
        "content": (
            "Malware is software designed to harm, spy on, or gain unauthorized access to a device. "
            "Attackers frequently disguise executables or scripts using double extensions (such as invoice.pdf.exe), "
            "password-protected or encrypted ZIP archives that evade automated scanners, or macro-enabled Office documents "
            "(.docm, .xlsm). PDF files can also embed JavaScript or launch actions (/Launch, /OpenAction). "
            "Before opening a downloaded file, verify its SHA-256 hash reputation, confirm the file extension matches its "
            "actual file signature, and never assume a file with 'no known detections' is 100% safe."
        ),
    },
    {
        "doc_id": "ransomware-defense",
        "topic": "ransomware",
        "source_title": "CyberShield Guide: Ransomware Prevention & Recovery",
        "source_reference": "CyberShield Verified KB / CISA Ransomware Best Practices",
        "content": (
            "Ransomware encrypts personal or organizational files and demands payment for the decryption key. "
            "Most ransomware infections begin with phishing attachments, malicious downloads, or unpatched software vulnerabilities. "
            "Key defenses include maintaining offline or immutable backups (the 3-2-1 backup rule), keeping operating systems "
            "and browsers updated, avoiding untrusted executables and cracked software, and restricting unnecessary administrative privileges. "
            "If ransomware is suspected, disconnect the device from the network immediately to stop spread and do not pay the ransom, "
            "as payment does not guarantee file recovery."
        ),
    },
    {
        "doc_id": "web-vulnerabilities-headers",
        "topic": "vulnerabilities",
        "source_title": "CyberShield Guide: HTTPS, TLS & Web Security Headers",
        "source_reference": "CyberShield Verified KB / OWASP Secure Headers Project",
        "content": (
            "Websites protect users in transit using HTTPS (TLS encryption). Without HTTPS, attackers on the same Wi-Fi or "
            "network can intercept or modify traffic. Beyond HTTPS, modern websites use HTTP security headers to reduce client-side "
            "vulnerabilities: Strict-Transport-Security (HSTS) forces browsers to use HTTPS; Content-Security-Policy (CSP) reduces "
            "cross-site scripting (XSS) risk; X-Frame-Options helps prevent clickjacking; X-Content-Type-Options stops MIME-type sniffing; "
            "and Referrer-Policy limits sensitive URL leakage. Missing headers do not mean a site is malicious, but they indicate "
            "weaker defense-in-depth."
        ),
    },
    {
        "doc_id": "suspicious-urls-typosquatting",
        "topic": "suspicious_urls",
        "source_title": "CyberShield Guide: Suspicious URLs, Shorteners & Typosquatting",
        "source_reference": "CyberShield Verified KB / Domain & URL Inspection",
        "content": (
            "Attackers use deceptive URLs to mimic legitimate websites. Typosquatting registers domains with slight misspellings "
            "or lookalike characters (homoglyphs such as 'paypa1' or 'g00gle' or Punycode 'xn--' domains). Other warning signs include "
            "raw IP addresses instead of domain names, excessive subdomains (e.g., google.com.verify-user.xyz), and URL shorteners "
            "(bit.ly, tinyurl.com) that conceal the final destination until redirected. Always inspect the final resolved domain "
            "and look for the actual registered domain immediately before the first single slash."
        ),
    },
    {
        "doc_id": "oauth-login-security",
        "topic": "oauth",
        "source_title": "CyberShield Guide: OAuth Authorization vs Fake Login Pages",
        "source_reference": "CyberShield Verified KB / OAuth 2.0 Security Best Practices",
        "content": (
            "OAuth 2.0 allows you to sign in to third-party apps without sharing your password with them. Using OAuth alone is "
            "normal and not a sign of compromise. However, you should distinguish three cases: (1) A legitimate OAuth flow is hosted "
            "on the official provider domain (such as accounts.google.com) over HTTPS and clearly lists requested permissions (scopes); "
            "(2) A suspicious third-party OAuth request may ask for overly broad scopes (such as full email or drive write access), "
            "omit CSRF 'state' protection, or use an insecure HTTP/IP redirect_uri; (3) A fake login page mimics a trusted brand on a "
            "lookalike domain to steal your password directly."
        ),
    },
    {
        "doc_id": "permissions-privacy",
        "topic": "permissions",
        "source_title": "CyberShield Guide: Browser & Android App Permissions",
        "source_reference": "CyberShield Verified KB / Principle of Least Privilege",
        "content": (
            "Applications and websites request permissions to access sensitive device capabilities such as Camera, Microphone, "
            "Precise Location, Contacts, SMS, Call Logs, and Storage. Following the principle of least privilege, an app should only "
            "request permissions directly needed for its core feature—for example, a flashlight or simple calculator app does not need "
            "Contacts, SMS, or Microphone access. On Android, declaring a permission in AndroidManifest.xml does not prove it is granted "
            "at runtime, but excessive sensitive permissions warrant caution. Revoke unused permissions in Android Settings or Chrome Site Settings."
        ),
    },
    {
        "doc_id": "online-fraud-data-protection",
        "topic": "online_fraud",
        "source_title": "CyberShield Guide: Online Fraud & Personal Data Protection",
        "source_reference": "CyberShield Verified KB / Digital Hygiene & Breach Response",
        "content": (
            "Online fraud and identity theft often rely on leaked credentials from past data breaches, exposed API keys or tokens, "
            "and reused passwords. If an email address appears in a breach, attackers may attempt credential stuffing across other "
            "websites. Protect yourself by using unique passwords for every account (with a password manager), enabling 2FA, checking "
            "documents for accidentally exposed phone numbers, payment cards, or API keys before sharing, and never sharing OTP codes "
            "with anyone."
        ),
    },
]
