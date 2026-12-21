import re
from pathlib import Path


RULES_PATH = Path(__file__).resolve().parent.parent / "rules" / "malware_indicators.yar"

try:
    import yara as _native_yara  # type: ignore
except ImportError:
    _native_yara = None


_COMPILED_NATIVE = None
_PARSED_RULES: list[dict] | None = None


def _parse_yar_rules(text: str) -> list[dict]:
    """Parse standard CyberShield .yar rules for fallback matching when yara-python is unavailable."""
    rules: list[dict] = []
    rule_pattern = re.compile(
        r"rule\s+([A-Za-z0-9_]+)\s*\{(.*?)\n\}",
        re.DOTALL,
    )

    for match in rule_pattern.finditer(text):
        rule_name = match.group(1)
        body = match.group(2)

        meta: dict[str, str] = {}
        strings: dict[str, tuple[bytes, bool]] = {}
        condition = ""

        section = None
        for raw_line in body.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("//"):
                continue
            if line == "meta:":
                section = "meta"
                continue
            if line == "strings:":
                section = "strings"
                continue
            if line == "condition:":
                section = "condition"
                continue

            if section == "meta" and "=" in line:
                k, v = line.split("=", 1)
                meta[k.strip()] = v.strip().strip('"')
            elif section == "strings" and "=" in line:
                var_part, val_part = line.split("=", 1)
                var_name = var_part.strip()
                nocase = bool(re.search(r'"\s+nocase\b', val_part))
                str_match = re.search(r'"((?:\\.|[^"\\])*)"', val_part)
                if str_match:
                    literal = (
                        str_match.group(1)
                        .replace("\\\\", "\\")
                        .replace('\\"', '"')
                    )
                    raw_bytes = literal.encode("utf-8")
                    strings[var_name] = (raw_bytes.lower() if nocase else raw_bytes, nocase)
            elif section == "condition":
                condition = f"{condition} {line}".strip()

        rules.append({
            "name": rule_name,
            "meta": meta,
            "strings": strings,
            "condition": condition,
        })

    return rules


def _eval_fallback_condition(condition: str, matched_vars: set[str], all_vars: set[str]) -> bool:
    cond = condition.strip()
    if cond in all_vars:
        return cond in matched_vars
    if cond == "any of them":
        return len(matched_vars) >= 1
    if cond == "all of them":
        return len(all_vars) > 0 and matched_vars == all_vars

    m_of_them = re.fullmatch(r"(\d+)\s+of\s+them", cond)
    if m_of_them:
        return len(matched_vars) >= int(m_of_them.group(1))

    m_and_group = re.fullmatch(r"(\$[A-Za-z0-9_]+)\s+and\s+(\d+)\s+of\s+\(([^)]+)\)", cond)
    if m_and_group:
        lead_var = m_and_group.group(1)
        needed = int(m_and_group.group(2))
        group_vars = {v.strip() for v in m_and_group.group(3).split(",") if v.strip()}
        return lead_var in matched_vars and len(matched_vars & group_vars) >= needed

    m_group = re.fullmatch(r"(\d+)\s+of\s+\(([^)]+)\)", cond)
    if m_group:
        needed = int(m_group.group(1))
        group_vars = {v.strip() for v in m_group.group(2).split(",") if v.strip()}
        return len(matched_vars & group_vars) >= needed

    return False


def _load_rules():
    global _COMPILED_NATIVE, _PARSED_RULES
    if not RULES_PATH.exists():
        return

    if _native_yara is not None and _COMPILED_NATIVE is None:
        _COMPILED_NATIVE = _native_yara.compile(filepath=str(RULES_PATH))
    elif _PARSED_RULES is None:
        _PARSED_RULES = _parse_yar_rules(RULES_PATH.read_text(encoding="utf-8"))


def scan_bytes_with_yara(data: bytes, source_label: str = "file") -> dict:
    """Scan raw bytes using native yara-python if installed, else the built-in .yar rule matcher."""
    _load_rules()

    if _native_yara is not None and _COMPILED_NATIVE is not None:
        matches = _COMPILED_NATIVE.match(data=data)
        hits = [
            {
                "rule": m.rule,
                "severity": str(m.meta.get("severity", "medium")).lower(),
                "description": m.meta.get("description", "Matched YARA rule."),
                "location": source_label,
            }
            for m in matches
        ]
        return {
            "engine": "yara-python",
            "rules_file": RULES_PATH.name,
            "match_count": len(hits),
            "matches": hits,
        }

    rules = _PARSED_RULES or []
    lower_data = data.lower()
    hits = []

    for rule in rules:
        matched_vars: set[str] = set()
        for var_name, (needle, nocase) in rule["strings"].items():
            haystack = lower_data if nocase else data
            if needle in haystack:
                matched_vars.add(var_name)

        if _eval_fallback_condition(rule["condition"], matched_vars, set(rule["strings"].keys())):
            hits.append({
                "rule": rule["name"],
                "severity": str(rule["meta"].get("severity", "medium")).lower(),
                "description": rule["meta"].get("description", "Matched YARA rule."),
                "location": source_label,
            })

    return {
        "engine": "builtin-yar-matcher",
        "rules_file": RULES_PATH.name,
        "match_count": len(hits),
        "matches": hits,
    }
