import textwrap
from datetime import datetime


def _pdf_escape(text: str) -> str:
    """Normalize text to Latin-1 and escape PDF string literals."""
    safe = text.encode("latin-1", "replace").decode("latin-1")
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _build_pdf_bytes(pages_lines: list[list[tuple[str, int]]]) -> bytes:
    """Assemble a valid multi-page PDF 1.4 document from styled text lines."""
    objects: list[bytes] = []

    # 1: Catalog, 2: Pages, 3: Regular Font, 4: Bold Font
    objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")

    page_obj_ids: list[int] = []
    next_id = 5
    page_entries: list[tuple[int, int, bytes]] = []

    for lines in pages_lines:
        stream_parts = ["BT\n"]
        y = 755
        for text, size in lines:
            font = "/F2" if size >= 12 else "/F1"
            escaped = _pdf_escape(text)
            stream_parts.append(f"{font} {size} Tf\n1 0 0 1 50 {y} Tm\n({escaped}) Tj\n")
            y -= size + 5
        stream_parts.append("ET\n")
        content_bytes = "".join(stream_parts).encode("latin-1")

        content_id = next_id
        page_id = next_id + 1
        next_id += 2
        page_obj_ids.append(page_id)
        page_entries.append((content_id, page_id, content_bytes))

    kids_str = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
    objects.append(
        f"2 0 obj\n<< /Type /Pages /Kids [{kids_str}] /Count {len(page_obj_ids)} >>\nendobj\n".encode("ascii")
    )
    objects.append(
        b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n"
    )
    objects.append(
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n"
    )

    for content_id, page_id, content_bytes in page_entries:
        objects.append(
            f"{content_id} 0 obj\n<< /Length {len(content_bytes)} >>\nstream\n".encode("ascii")
            + content_bytes
            + b"\nendstream\nendobj\n"
        )
        objects.append(
            f"{page_id} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {content_id} 0 R >>\nendobj\n".encode("ascii")
        )

    header = b"%PDF-1.4\n"
    body = bytearray(header)
    offsets: list[int] = [0]

    for obj in objects:
        offsets.append(len(body))
        body.extend(obj)

    xref_pos = len(body)
    body.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    body.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        body.extend(f"{off:010d} 00000 n \n".encode("ascii"))

    body.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(body)


def _paginate(lines: list[tuple[str, int]]) -> list[list[tuple[str, int]]]:
    """Split lines into PDF pages based on vertical height."""
    pages: list[list[tuple[str, int]]] = []
    current: list[tuple[str, int]] = []
    y = 755

    for text, size in lines:
        step = size + 5
        if y - step < 50 and current:
            pages.append(current)
            current = []
            y = 755
        current.append((text, size))
        y -= step

    if current or not pages:
        pages.append(current)
    return pages


def generate_scan_pdf(scan) -> bytes:
    """Generate a formatted CyberShield PDF report for a Scan ORM record."""
    result = scan.result if isinstance(scan.result, dict) else {}
    lines: list[tuple[str, int]] = []

    def add_wrapped(text: str, size: int = 10, prefix: str = ""):
        width = 82 if size <= 10 else 65
        wrapped = textwrap.wrap(str(text), width=width) or [""]
        for idx, chunk in enumerate(wrapped):
            line_prefix = prefix if idx == 0 else (" " * len(prefix))
            lines.append((f"{line_prefix}{chunk}", size))

    lines.append(("CYBERSHIELD SECURITY REPORT", 16))
    lines.append(("Think Before You Click - Personal Digital Safety Platform", 10))
    lines.append(("", 8))

    created_str = (
        scan.created_at.strftime("%Y-%m-%d %H:%M:%S UTC")
        if isinstance(scan.created_at, datetime)
        else str(scan.created_at or "Unknown")
    )

    lines.append(("SCAN SUMMARY", 12))
    add_wrapped(f"Report ID: #{scan.id}")
    add_wrapped(f"Module / Type: {scan.scan_type.upper()}")
    add_wrapped(f"Target: {scan.target}")
    add_wrapped(f"Status: {scan.status}")
    add_wrapped(f"Scanned At: {created_str}")

    if result.get("risk_label") or result.get("classification_label"):
        label = result.get("risk_label") or result.get("classification_label")
        add_wrapped(f"Risk Assessment: {label}")
    if result.get("security_score") is not None:
        add_wrapped(f"Security Score: {result['security_score']}/100")
    if result.get("sha256"):
        add_wrapped(f"SHA-256: {result['sha256']}")

    findings = result.get("findings") or []
    lines.append(("", 8))
    lines.append((f"FINDINGS ({len(findings)})", 12))
    if not findings:
        add_wrapped("No findings recorded for this scan.")
    else:
        for idx, item in enumerate(findings, start=1):
            if not isinstance(item, dict):
                continue
            title = item.get("name") or item.get("title") or item.get("permission") or "Finding"
            sev = str(item.get("severity", "info")).upper()
            add_wrapped(f"{idx}. [{sev}] {title}", 10)
            if item.get("description"):
                add_wrapped(item["description"], 9, prefix="   ")

    recommendations = result.get("recommendations") or []
    if recommendations:
        lines.append(("", 8))
        lines.append(("RECOMMENDATIONS", 12))
        for rec in recommendations:
            add_wrapped(str(rec), 10, prefix="- ")

    limitations = result.get("limitations") or []
    if limitations:
        lines.append(("", 8))
        lines.append(("IMPORTANT LIMITATIONS", 12))
        for lim in limitations:
            add_wrapped(str(lim), 9, prefix="- ")

    return _build_pdf_bytes(_paginate(lines))
