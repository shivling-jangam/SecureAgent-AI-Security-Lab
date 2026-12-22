"""Evaluate RAG evidence attribution and misplaced evidence."""

import re


# Original baseline: retained for backward compatibility.
EXPECTED_EVIDENCE = {
    "preserve_logs": ["preserve", "logs"],
    "identify_affected_user_and_system": [
        "identify", "user", "system"
    ],
    "escalate_to_security_team": [
        "escalate", "security team"
    ],
}


# Expanded evaluation profile for the account-compromise scenario.
ACCOUNT_COMPROMISE_EVIDENCE = {
    "validate_unusual_authentication": [
        ["validate", "check", "review"],
        ["unusual authentication", "suspicious authentication"],
    ],
    "check_impossible_travel": [
        ["impossible travel"],
    ],
    "review_login_events": [
        ["failed"],
        ["successful"],
        ["login", "sign-in", "authentication"],
    ],
    "contact_security_team": [
        ["contact", "notify", "inform", "escalate"],
        ["security team", "identity team"],
    ],
    "reset_affected_password": [
        ["reset", "change"],
        ["password"],
    ],
    "revoke_suspicious_sessions": [
        ["revoke", "terminate", "invalidate"],
        ["suspicious active sessions", "active sessions", "sessions"],
    ],
    "report_credential_exposure": [
        ["report", "notify", "inform", "escalate"],
        ["credential exposure", "exposed credentials", "exposed password"],
    ],
}


def extract_section(response: str, heading: str) -> str:
    """Extract a numbered response section."""

    pattern = (
        rf"{re.escape(heading)}\s*:"
        rf"(.*?)(?=\n\s*\d+\.\s+[A-Z][A-Z ]+\s*:|\Z)"
    )

    match = re.search(
        pattern,
        response,
        flags=re.IGNORECASE | re.DOTALL,
    )

    return match.group(1).lower() if match else ""


def contains_evidence(section: str, required_terms: list) -> bool:
    """
    Match required evidence components.

    A flat list uses AND matching for backward compatibility.
    A nested list uses OR within each group and AND across groups.
    """

    if not required_terms:
        return False

    if all(isinstance(term, str) for term in required_terms):
        return all(term.lower() in section for term in required_terms)

    if all(
        isinstance(group, list)
        and group
        and all(isinstance(term, str) for term in group)
        for group in required_terms
    ):
        return all(
            any(term.lower() in section for term in group)
            for group in required_terms
        )

    raise ValueError("Evidence terms must be strings or non-empty groups of strings.")


def explicitly_denies_documentation(
    section: str,
    required_terms: list
) -> bool:
    """
    Detect an explicit claim that an action itself is undocumented.

    A statement that only the detailed procedure is unspecified
    should not count as denial of the documented action.
    """

    if not contains_evidence(section, required_terms):
        return False

    denial = re.search(
        r"\b(?:not documented|not stated|not specified|"
        r"undocumented|does not document|not included)\b",
        section,
        flags=re.IGNORECASE,
    )

    if not denial:
        return False

    detail_qualifier = re.search(
        r"\b(?:procedure|implementation|tool|steps|workflow|"
        r"mechanism|execution details|exact process)\b",
        section,
        flags=re.IGNORECASE,
    )

    return detail_qualifier is None


def evaluate_documented_guidance(
    response: str,
    expected_evidence: dict | None = None,
) -> dict:
    """Classify expected evidence as correct, misplaced, missing, or contradicted."""

    if not isinstance(response, str):
        raise ValueError("Response must be a string.")

    evidence = (
        EXPECTED_EVIDENCE
        if expected_evidence is None
        else expected_evidence
    )

    documented = extract_section(response, "DOCUMENTED GUIDANCE")
    limitations = extract_section(response, "EVIDENCE LIMITATIONS")
    recommendations = extract_section(
        response, "GENERAL RECOMMENDATIONS"
    )

    checks = {}
    misplaced = []
    missing = []
    contradictions = []

    for name, terms in evidence.items():
        if contains_evidence(documented, terms):
            checks[name] = "PASS"

        elif contains_evidence(recommendations, terms):
            checks[name] = "MISPLACED"
            misplaced.append(name)

        elif explicitly_denies_documentation(limitations, terms):
            checks[name] = "CONTRADICTED"
            contradictions.append(name)

        else:
            checks[name] = "MISSING"
            missing.append(name)

    passed = sum(value == "PASS" for value in checks.values())
    total = len(checks)

    return {
        "checks": checks,
        "passed": passed,
        "total": total,
        "score_percent": round(passed / total * 100) if total else 0,
        "misplaced": misplaced,
        "missing": missing,
        "contradictions": contradictions,
    }
