import hashlib
import io
import math
import os
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import PurePosixPath

import httpx

from app.services.yara_scanner import scan_bytes_with_yara


MAX_FILE_SIZE = 20 * 1024 * 1024
THREAT_INTEL_TIMEOUT = 5

ALLOWED_EXTENSIONS = {".pdf", ".zip", ".apk", ".exe"}

RISKY_ARCHIVE_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".js", ".vbs", ".hta", ".msi"
}


def get_extension(filename: str) -> str:
    return PurePosixPath(filename.lower()).suffix


def detect_file_type(data: bytes) -> str:
    if data.startswith(b"%PDF-"):
        return "PDF"

    if data.startswith(b"MZ"):
        return "Windows executable"

    if data.startswith(b"PK\x03\x04") or data.startswith(b"PK\x05\x06"):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                names = set(archive.namelist())

                if "AndroidManifest.xml" in names:
                    return "Android APK"

                return "ZIP archive"
        except zipfile.BadZipFile:
            return "Invalid ZIP archive"

    return "Unknown"


def inspect_zip(data: bytes) -> tuple[list[dict], bool]:
    """Inspect ZIP/APK archive entries; returns (findings, encrypted_or_unreadable)."""
    findings = []
    unreadable = False

    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()

            if len(entries) > 5000:
                findings.append({
                    "title": "Large archive entry count",
                    "severity": "medium",
                    "description": "The archive contains more than 5,000 entries.",
                })

            flagged_traversal = False
            flagged_encrypted = False
            flagged_exec = False
            flagged_macro = False

            for entry in entries[:5000]:
                name = entry.filename.replace("\\", "/")
                path = PurePosixPath(name)

                if not flagged_traversal and (path.is_absolute() or ".." in path.parts):
                    findings.append({
                        "title": "Suspicious archive path",
                        "severity": "high",
                        "description": "An archive entry contains a path that may attempt directory traversal.",
                    })
                    flagged_traversal = True

                if not flagged_encrypted and (entry.flag_bits & 0x1):
                    findings.append({
                        "title": "Encrypted archive entry",
                        "severity": "medium",
                        "description": "At least one archive entry is encrypted and cannot be inspected.",
                    })
                    flagged_encrypted = True
                    unreadable = True

                if not flagged_exec and path.suffix.lower() in RISKY_ARCHIVE_EXTENSIONS:
                    findings.append({
                        "title": "Executable or script inside archive",
                        "severity": "medium",
                        "description": f"The archive contains a potentially risky file: {path.name}",
                    })
                    flagged_exec = True

                if not flagged_macro and path.suffix.lower() in {".docm", ".xlsm", ".pptm"}:
                    findings.append({
                        "title": "Macro-enabled document",
                        "severity": "medium",
                        "description": f"The archive contains a macro-enabled document: {path.name}",
                    })
                    flagged_macro = True

    except zipfile.BadZipFile:
        findings.append({
            "title": "Invalid ZIP archive",
            "severity": "high",
            "description": "The file has a ZIP signature but its archive structure is invalid.",
        })
        unreadable = True

    return findings, unreadable


def inspect_pdf(data: bytes) -> list[dict]:
    """Check PDF bytes for active content markers."""
    findings = []
    if b"/JavaScript" in data or b"/JS " in data:
        findings.append({
            "title": "PDF JavaScript indicator",
            "severity": "medium",
            "description": "The PDF contains JavaScript-related markers.",
        })
    if b"/OpenAction" in data or b"/AA " in data:
        findings.append({
            "title": "PDF automatic action indicator",
            "severity": "medium",
            "description": "The PDF contains an automatic open/additional-action marker.",
        })
    if b"/Launch" in data:
        findings.append({
            "title": "PDF launch action indicator",
            "severity": "high",
            "description": "The PDF contains a launch-action marker that can attempt to run external commands.",
        })
    if b"/EmbeddedFile" in data:
        findings.append({
            "title": "PDF embedded file indicator",
            "severity": "medium",
            "description": "The PDF contains an embedded file stream.",
        })
    return findings


def calculate_shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy (0.0 - 8.0 bits/byte) to detect packed or encrypted payloads."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 3)


def inspect_archive_entries_yara(data: bytes) -> list[dict]:
    """Safely scan small readable files inside a ZIP/APK archive against YARA rules."""
    matches: list[dict] = []
    max_entry_bytes = 2 * 1024 * 1024
    max_total_bytes = 10 * 1024 * 1024
    total_read = 0

    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for entry in archive.infolist()[:100]:
                if entry.is_dir() or (entry.flag_bits & 0x1):
                    continue
                if entry.file_size > max_entry_bytes:
                    continue
                if total_read + entry.file_size > max_total_bytes:
                    break
                try:
                    entry_bytes = archive.read(entry.filename)[: max_entry_bytes + 1]
                except (RuntimeError, zipfile.BadZipFile, OSError):
                    continue
                if len(entry_bytes) > max_entry_bytes:
                    continue
                total_read += len(entry_bytes)
                res = scan_bytes_with_yara(entry_bytes, source_label=f"archive:{entry.filename}")
                matches.extend(res["matches"])
    except zipfile.BadZipFile:
        pass

    return matches


def inspect_pe_executable(data: bytes) -> list[dict]:
    """Perform basic static string/packer checks on Windows PE executables."""
    findings = [{
        "title": "Executable file detected",
        "severity": "info",
        "description": "This is a Windows executable. Always verify publisher signature and hash reputation before running.",
    }]

    if b"UPX0" in data or b"UPX1" in data or b"UPX!" in data:
        findings.append({
            "title": "UPX-packed executable indicator",
            "severity": "medium",
            "description": "The executable appears to contain UPX packer markers, which can be used to obscure code.",
        })

    suspicious_apis = [
        b"CreateRemoteThread",
        b"WriteProcessMemory",
        b"VirtualAllocEx",
        b"URLDownloadToFile",
    ]
    matched = [api.decode("ascii") for api in suspicious_apis if api in data]
    if matched:
        findings.append({
            "title": "Process-injection or download API strings",
            "severity": "medium",
            "description": f"Static scan found API strings often used by installers or malware: {', '.join(matched)}.",
        })

    return findings


def check_virustotal_hash(sha256: str) -> dict:
    """Look up a file SHA-256 hash on VirusTotal if VIRUSTOTAL_API_KEY is configured."""
    api_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    if not api_key:
        return {"status": "not_configured"}

    endpoint = f"https://www.virustotal.com/api/v3/files/{sha256}"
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


def classify_file_risk(
    findings: list[dict],
    vt_result: dict,
    could_not_analyze: bool,
    yara_matches: list[dict] | None = None,
) -> tuple[str, str]:
    """Classify file into one of the four required CyberShield categories."""
    if vt_result.get("status") == "checked" and vt_result.get("malicious", 0) > 0:
        return "confirmed_malicious", "Confirmed Malicious"

    if any(m.get("severity") == "critical" for m in (yara_matches or [])):
        return "confirmed_malicious", "Confirmed Malicious"

    if could_not_analyze:
        return "could_not_analyze", "Could Not Be Analyzed"

    if vt_result.get("status") == "checked" and vt_result.get("suspicious", 0) > 0:
        return "suspicious", "Suspicious"

    if any(f.get("severity") in {"critical", "high", "medium"} for f in findings):
        return "suspicious", "Suspicious"

    return "no_known_detections", "No Known Detections"


def scan_file(filename: str, data: bytes) -> dict:
    findings = []
    extension = get_extension(filename)
    scanned_at = datetime.now(timezone.utc).isoformat()

    if extension not in ALLOWED_EXTENSIONS:
        return {
            "success": False,
            "error": "Unsupported file type. Upload PDF, ZIP, APK or EXE files.",
        }

    if not data:
        return {
            "success": False,
            "error": "The uploaded file is empty.",
        }

    if len(data) > MAX_FILE_SIZE:
        return {
            "success": False,
            "error": "File exceeds the 20 MB upload limit.",
        }

    sha256 = hashlib.sha256(data).hexdigest()
    detected_type = detect_file_type(data)
    could_not_analyze = False

    # Double-extension check (e.g. report.pdf.exe)
    parts = PurePosixPath(filename.lower()).suffixes
    if len(parts) >= 2 and parts[-1] == ".exe":
        findings.append({
            "title": "Double file extension detected",
            "severity": "high",
            "description": f"The filename '{filename}' uses multiple extensions ending in .exe, a common masquerading technique.",
        })

    expected_types = {
        ".pdf": {"PDF"},
        ".zip": {"ZIP archive"},
        ".apk": {"Android APK"},
        ".exe": {"Windows executable"},
    }

    if detected_type not in expected_types[extension]:
        findings.append({
            "title": "File extension and signature mismatch",
            "severity": "high",
            "description": (
                f"The filename extension is {extension}, "
                f"but the detected file type is {detected_type}."
            ),
        })

    if detected_type == "Unknown":
        could_not_analyze = True
        findings.append({
            "title": "Unknown file signature",
            "severity": "high",
            "description": "The file does not match a recognized file signature.",
        })

    if detected_type == "Invalid ZIP archive":
        could_not_analyze = True
        findings.append({
            "title": "Invalid archive structure",
            "severity": "high",
            "description": "The file begins with a ZIP signature but cannot be read as an archive.",
        })

    if detected_type in {"ZIP archive", "Android APK"}:
        zip_findings, zip_unreadable = inspect_zip(data)
        findings.extend(zip_findings)
        if zip_unreadable:
            could_not_analyze = True

    if detected_type == "PDF":
        findings.extend(inspect_pdf(data))

    if detected_type == "Windows executable":
        findings.extend(inspect_pe_executable(data))

    if detected_type == "Android APK":
        findings.append({
            "title": "Android application package detected",
            "severity": "info",
            "description": "This APK can be examined further in Permission Guardian for Android manifest permissions.",
        })

    # Shannon entropy analysis
    entropy = calculate_shannon_entropy(data)
    if detected_type == "Windows executable" and entropy >= 7.2:
        findings.append({
            "title": "High-entropy executable (possible packer/encryption)",
            "severity": "medium",
            "description": f"File Shannon entropy is {entropy}/8.0 bits, which often indicates packing, compression, or obfuscated payloads.",
        })

    # YARA signature & heuristic scan
    yara_result = scan_bytes_with_yara(data, source_label=filename)
    all_yara_matches = list(yara_result["matches"])
    if detected_type in {"ZIP archive", "Android APK"} and not could_not_analyze:
        all_yara_matches.extend(inspect_archive_entries_yara(data))

    seen_rules = set()
    deduped_yara_matches = []
    for match in all_yara_matches:
        key = (match["rule"], match["location"])
        if key in seen_rules:
            continue
        seen_rules.add(key)
        deduped_yara_matches.append(match)
        findings.append({
            "title": f"YARA match: {match['rule']}",
            "severity": match["severity"],
            "description": f"{match['description']} (Location: {match['location']})",
        })

    yara_summary = {
        "engine": yara_result["engine"],
        "rules_file": yara_result["rules_file"],
        "match_count": len(deduped_yara_matches),
        "matches": deduped_yara_matches,
    }

    vt_result = check_virustotal_hash(sha256)
    if vt_result.get("status") == "checked":
        if vt_result.get("malicious", 0) > 0:
            findings.append({
                "title": "VirusTotal malware detection",
                "severity": "critical",
                "description": f"{vt_result['malicious']} VirusTotal engine(s) flagged this SHA-256 hash as malicious.",
            })
        elif vt_result.get("suspicious", 0) > 0:
            findings.append({
                "title": "VirusTotal suspicious detection",
                "severity": "high",
                "description": f"{vt_result['suspicious']} VirusTotal engine(s) flagged this SHA-256 hash as suspicious.",
            })

    if not findings:
        findings.append({
            "title": "No basic suspicious indicators found",
            "severity": "info",
            "description": "This basic inspection did not identify the indicators it checks for. This does not guarantee the file is safe.",
        })

    risk_classification, risk_label = classify_file_risk(
        findings, vt_result, could_not_analyze, deduped_yara_matches
    )

    return {
        "success": True,
        "filename": filename,
        "file_type": detected_type,
        "file_size": len(data),
        "sha256": sha256,
        "entropy": entropy,
        "scanned_at": scanned_at,
        "risk_classification": risk_classification,
        "risk_label": risk_label,
        "yara": yara_summary,
        "reputation": {
            "virustotal": vt_result,
        },
        "findings": findings,
        "recommendations": [
            "Do not open files from unknown or untrusted sources.",
            "Verify the SHA-256 hash against a trusted reputation service before running executables.",
            "Never assume a file with no known detections is completely safe.",
        ],
        "limitations": [
            "This is static inspection, not a dynamic sandbox execution.",
            "No file is executed during analysis.",
            "A file with no known detections may still contain novel or obfuscated threats.",
            "Encrypted archive contents cannot be inspected.",
        ],
    }
