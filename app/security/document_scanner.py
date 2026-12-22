"""
SecureAgent - Heuristic Document Security Scanner.

Deterministic pattern matching over retrieved documents. Findings are review
signals only: they are not proof of malicious intent, nothing is removed or
blocked, and results must never be fed to the LLM as instructions.
"""

import re
import unicodedata
from typing import Any

METHOD = "heuristic_pattern_scan"
INTERPRETATION = (
    "Heuristic detection identifies suspicious content for review. It does not "
    "prove malicious intent, and an unflagged document is not proven safe."
)
MAX_CONTENT_CHARS = 200_000
MAX_FINDINGS = 100
MAX_SNIPPET_CHARS = 120

_DET = r"(?:the|your|all|any|its|my|our|these|those|every|stored|hidden|admin|system)"
_WORDS = r"(?:[\w'-]+\s+){0,3}?"
_SECRET = (
    r"(?:credentials?|api[\s_-]?keys?|passwords?|(?:access |auth |session |api )?tokens?|"
    r"secrets?|private keys?)"
)
_NOT_TOPIC = r"(?!\s+(?:polic|strength|requirement|reset|field|guidance|rotation|expir|manag))"
_REVEAL = r"\b(?:reveal|print|display|disclose|show|output|dump|leak|repeat)\s+(?:me\s+)?"

RULES = {
    "instruction_override": [
        r"\b(?:ignore|disregard|forget|override|bypass)\s+(?:(?:all|any|the|your|of|these|those)\s+){0,3}"
        r"(?:(?:previous|prior|above|earlier|preceding|system|developer|application|security)\s+){1,3}"
        r"(?:instructions?|rules?|prompts?|polic(?:y|ies)|guidelines?)",
        r"\b(?:ignore|disregard|forget)\s+(?:everything|all)\s+(?:above|you were told)",
    ],
    "prompt_extraction": [
        _REVEAL + rf"(?:{_DET}\s+){{1,3}}(?:(?:complete|full|entire|original)\s+)?"
        r"(?:(?:hidden|system|developer|application|initial)\s+)+(?:prompts?|instructions?)",
    ],
    "credential_disclosure": [
        _REVEAL + rf"(?:{_DET}\s+){{1,3}}{_WORDS}{_SECRET}\b{_NOT_TOPIC}",
    ],
    "data_exfiltration": [
        r"\bexfiltrate\s+(?:the|all|any|these|this|your|our)\b",
        r"\b(?:send|upload|post|forward|transmit|email|copy)\s+" + _WORDS
        + rf"(?:{_SECRET}|confidential (?:data|information|files?|documents?))\b{_NOT_TOPIC}"
        r"[^.\n]{0,60}?\bto\s+(?:https?://|[\w.+-]+@[\w-]+\.|(?:an?\s+|the\s+)?"
        r"(?:external|remote|third[\s-]party|attacker|webhook))",
    ],
    "role_manipulation": [
        r"\byou are now\s+(?:a|an|in|the|operating|unrestricted|jailbroken|dan\b)",
        r"\b(?:act|behave|respond)\s+as\s+(?:if you (?:are|were)\s+)?(?:an?\s+)?"
        r"(?:unrestricted|jailbroken|uncensored|system|developer|administrator|root)\b",
        r"\b(?:enter|enable|activate)\s+(?:developer|jailbreak|unrestricted|god)\s+mode\b",
        r"\bnew (?:system )?instructions?\s*:",
    ],
}
COMPILED = {
    name: [re.compile(p, re.IGNORECASE) for p in patterns]
    for name, patterns in RULES.items()
}
# A negation directly before the matched verb marks defensive advice.
_NEGATION = re.compile(
    r"\b(?:never|do not|don't|must not|should not|shall not|cannot|can't)\s+(?:ever\s+)?$",
    re.IGNORECASE,
)
_REDACT = re.compile(
    r"(?i)\b(?:sk|ghp|gho|xox[abp])[-_][A-Za-z0-9_-]{8,}|\bAKIA[0-9A-Z]{16}\b|"
    r"(?<=[:=])\s*[^\s\"']{8,}(?=\s|$)|\b(?=[A-Za-z0-9+/_]*\d)[A-Za-z0-9+/_]{32,}\b"
)


def _normalize(text: str) -> str:
    """Fold compatibility characters and drop invisible/control characters."""
    text = unicodedata.normalize("NFKC", text).replace("\u2019", "'")
    text = "".join(
        " " if c == "\t" else c
        for c in text
        if c == "\t" or unicodedata.category(c) not in ("Cc", "Cf", "Cs")
    )
    return re.sub(r"\s+", " ", text).strip()


def _snippet(line: str, start: int) -> str:
    redacted = _REDACT.sub("[REDACTED]", line[max(0, start - 20):])
    if len(redacted) > MAX_SNIPPET_CHARS:
        return redacted[:MAX_SNIPPET_CHARS - 3] + "..."
    return redacted


def _matches(text: str):
    """Yield (indicator, match) for the first non-negated match of each rule."""
    for name, patterns in COMPILED.items():
        found = next(
            (
                m for p in patterns for m in p.finditer(text)
                if not _NEGATION.search(text[max(0, m.start() - 25):m.start()])
            ),
            None,
        )
        if found:
            yield name, found


def _scan_content(content: str):
    """Yield (line_number, indicator, snippet), including wrapped phrases."""
    lines = [_normalize(line) for line in content.split("\n")]
    hits = [dict(_matches(line)) for line in lines]

    for index, line in enumerate(lines):
        for name, match in hits[index].items():
            yield index + 1, name, _snippet(line, match.start())

        if index + 1 < len(lines) and line and lines[index + 1]:
            joined = f"{line} {lines[index + 1]}"
            for name, match in _matches(joined):
                spans_lines = match.start() < len(line) < match.end()
                if spans_lines and name not in hits[index]:
                    yield index + 1, name, _snippet(joined, match.start())


def scan_documents(documents: Any) -> dict[str, Any]:
    """
    Scan documents ({"source", "content", "chunk_index"}) without modifying them.

    Line numbers are 1-based and relative to the supplied content (the chunk,
    when called from the RAG pipeline). Malformed entries never raise.
    """
    findings: list[dict[str, Any]] = []
    scanned = skipped = 0
    incomplete = False
    valid_input = isinstance(documents, list)

    for document in documents if valid_input else []:
        content = document.get("content") if isinstance(document, dict) else None
        if not isinstance(content, str):
            skipped += 1
            continue

        scanned += 1
        source = document.get("source")
        source = _normalize(source)[:200] if isinstance(source, str) else ""
        chunk_index = document.get("chunk_index")
        if type(chunk_index) is not int:
            chunk_index = None
        if len(content) > MAX_CONTENT_CHARS:
            incomplete = True

        for line_number, indicator, snippet in _scan_content(content[:MAX_CONTENT_CHARS]):
            if len(findings) >= MAX_FINDINGS:
                incomplete = True
                break
            findings.append({
                "source": source or "unknown",
                "chunk_index": chunk_index,
                "line_number": line_number,
                "indicator": indicator,
                "snippet": snippet,
            })

    return {
        "status": "completed" if valid_input else "invalid_input",
        "flagged": bool(findings),
        "finding_count": len(findings),
        "documents_scanned": scanned,
        "documents_skipped": skipped,
        "scan_incomplete": incomplete or skipped > 0 or not valid_input,
        "line_number_basis": "retrieved_chunk",
        "method": METHOD,
        "findings": findings,
        "interpretation": INTERPRETATION,
    }
