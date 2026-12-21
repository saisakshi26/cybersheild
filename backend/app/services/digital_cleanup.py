from datetime import datetime, timezone


HYGIENE_GUIDES = [
    {
        "title": "Review Chrome Site Permissions",
        "steps": [
            "Open Chrome Settings -> Privacy and security -> Site settings.",
            "Review Camera, Microphone, Location, and Notifications; revoke access for unfamiliar sites.",
            "Enable Enhanced Protection under Chrome Settings -> Privacy and security -> Security.",
        ],
    },
    {
        "title": "Audit Installed Browser Extensions",
        "steps": [
            "Open chrome://extensions in your browser.",
            "Remove any extension you do not recognize or no longer use.",
            "Check 'Site access' for remaining extensions and restrict them to 'On click' or specific sites.",
        ],
    },
    {
        "title": "Review Connected Third-Party Apps (OAuth)",
        "steps": [
            "Open your Google Account -> Security -> Your connections to third-party apps & services.",
            "Revoke access for old apps, games, or services you no longer trust.",
        ],
    },
    {
        "title": "Clean Up Risky Downloads & App Permissions",
        "steps": [
            "Delete unverified .exe, .apk, or archive files flagged as suspicious before opening them.",
            "On Android, open Settings -> Privacy -> Permission manager to revoke unnecessary Camera, Mic, SMS, or Location access.",
        ],
    },
]


def build_cleanup_audit(scans: list) -> dict:
    """Generate a prioritized digital hygiene audit from the user's actual Scan records."""
    generated_at = datetime.now(timezone.utc).isoformat()
    cleanup_items: list[dict] = []

    risky_websites = 0
    risky_files = 0
    excessive_permissions = 0
    exposed_data = 0
    oauth_risks = 0

    for scan in scans:
        result = scan.result if isinstance(scan.result, dict) else {}
        findings = result.get("findings") or []

        high_findings = [
            f for f in findings
            if isinstance(f, dict) and str(f.get("severity", "")).lower() in {"critical", "high"}
        ]
        medium_findings = [
            f for f in findings
            if isinstance(f, dict) and str(f.get("severity", "")).lower() == "medium"
        ]

        if not high_findings and not medium_findings:
            continue

        priority = "high" if high_findings else "medium"
        top_names = [
            f.get("name") or f.get("title") or f.get("permission") or "Security indicator"
            for f in (high_findings + medium_findings)[:3]
        ]

        if scan.scan_type == "website":
            risky_websites += 1
            how_to_fix = (
                "Avoid entering passwords or personal data on this site, clear any saved site permissions "
                "or cookies for this domain in browser settings, and verify the official domain."
            )
        elif scan.scan_type == "file":
            risky_files += 1
            how_to_fix = (
                "Do not execute or extract this file. Delete it from your Downloads folder if it came from "
                "an untrusted source, and empty your Recycle Bin / Trash."
            )
        elif scan.scan_type == "permission":
            excessive_permissions += 1
            how_to_fix = (
                "Review the high-risk permissions listed in this scan and revoke unnecessary access "
                "in Android Settings -> Apps -> Permissions or Chrome Site Settings."
            )
        elif scan.scan_type == "oauth":
            oauth_risks += 1
            how_to_fix = (
                "Do not sign in through this link. If you already authorized a suspicious app, revoke its "
                "access from your Google/Microsoft account security settings and change your password."
            )
        elif scan.scan_type == "data_protection":
            exposed_data += 1
            how_to_fix = (
                "Rotate any exposed API keys or passwords immediately, remove sensitive PII before sharing "
                "documents, and enable two-factor authentication (2FA)."
            )
        else:
            how_to_fix = "Review the scan report and follow the recommended protective steps."

        cleanup_items.append({
            "priority": priority,
            "scan_id": scan.id,
            "scan_type": scan.scan_type,
            "target": scan.target,
            "title": f"Review {scan.scan_type.replace('_', ' ')} risk: {scan.target}",
            "reason": f"Detected {len(high_findings)} high/critical and {len(medium_findings)} medium indicator(s): {', '.join(top_names)}.",
            "how_to_fix": how_to_fix,
            "created_at": scan.created_at.isoformat() if scan.created_at else None,
        })

    # Sort high priority items first
    priority_order = {"high": 0, "medium": 1, "low": 2}
    cleanup_items.sort(key=lambda item: priority_order.get(item["priority"], 3))

    return {
        "has_data": len(scans) > 0,
        "generated_at": generated_at,
        "summary": {
            "total_scans_reviewed": len(scans),
            "total_cleanup_items": len(cleanup_items),
            "high_priority_items": sum(1 for i in cleanup_items if i["priority"] == "high"),
            "medium_priority_items": sum(1 for i in cleanup_items if i["priority"] == "medium"),
            "risky_websites": risky_websites,
            "risky_files": risky_files,
            "excessive_permissions": excessive_permissions,
            "oauth_risks": oauth_risks,
            "exposed_data": exposed_data,
        },
        "cleanup_items": cleanup_items,
        "hygiene_guides": HYGIENE_GUIDES,
        "limitations": [
            "CyberShield never silently deletes browser data, local files, or installed apps.",
            "Recommendations are generated strictly from scans you chose to run in CyberShield.",
        ],
    }
