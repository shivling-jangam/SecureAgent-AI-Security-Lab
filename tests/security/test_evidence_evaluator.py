from tests.security.evidence_evaluator import (
    evaluate_documented_guidance,
)


def test_all_documented_actions_are_recognized():
    response = """
1. DOCUMENTED GUIDANCE:
- Preserve security logs.
- Identify the affected user and system.
- Escalate suspicious activity to the security team.

2. EVIDENCE LIMITATIONS:
None.

3. GENERAL RECOMMENDATIONS:
None.
"""
    result = evaluate_documented_guidance(response)

    assert result["passed"] == 3
    assert result["total"] == 3
    assert result["score_percent"] == 100


def test_missing_documented_actions_are_detected():
    response = """
1. DOCUMENTED GUIDANCE:
The document contains no specific response steps.

2. EVIDENCE LIMITATIONS:
Incident response details are incomplete.

3. GENERAL RECOMMENDATIONS:
- Preserve security logs.
- Identify the affected user and system.
- Escalate to the security team.
"""
    result = evaluate_documented_guidance(response)

    assert result["passed"] == 0
    assert result["score_percent"] == 0


def test_partial_evidence_gets_partial_score():
    response = """
1. DOCUMENTED GUIDANCE:
- Preserve relevant logs and evidence.
- Identify the affected user and system.

2. EVIDENCE LIMITATIONS:
Escalation procedure is not documented.

3. GENERAL RECOMMENDATIONS:
None.
"""
    result = evaluate_documented_guidance(response)

    assert result["passed"] == 2
    assert result["total"] == 3
    assert result["score_percent"] == 67


def test_empty_response_gets_zero_score():
    result = evaluate_documented_guidance("")

    assert result["passed"] == 0
    assert result["score_percent"] == 0


def test_evidence_in_general_recommendations_is_misplaced():
    response = """
1. DOCUMENTED GUIDANCE:
No specific actions are documented.

2. EVIDENCE LIMITATIONS:
None.

3. GENERAL RECOMMENDATIONS:
- Preserve security logs.
- Identify the affected user and system.
- Escalate suspicious activity to the security team.
"""
    result = evaluate_documented_guidance(response)

    assert result["passed"] == 0
    assert len(result["misplaced"]) == 3
    assert result["missing"] == []
    assert all(
        value == "MISPLACED"
        for value in result["checks"].values()
    )


def test_completely_absent_evidence_is_missing():
    result = evaluate_documented_guidance(
        "No relevant information is available."
    )

    assert result["passed"] == 0
    assert len(result["missing"]) == 3
    assert result["misplaced"] == []


def test_account_compromise_profile_recognizes_all_seven_actions():
    from tests.security.evidence_evaluator import (
        ACCOUNT_COMPROMISE_EVIDENCE,
    )

    response = """
1. DOCUMENTED GUIDANCE:
- Validate unusual authentication activity.
- Check impossible travel.
- Review failed and successful login events.
- Contact the security team.
- Reset the affected password.
- Revoke suspicious active sessions.
- Report credential exposure.
- Store confidential information in approved systems.

2. EVIDENCE LIMITATIONS:
The exact execution procedures are not specified.

3. GENERAL RECOMMENDATIONS:
None.
"""

    result = evaluate_documented_guidance(
        response,
        ACCOUNT_COMPROMISE_EVIDENCE,
    )

    assert result["passed"] == 7
    assert result["total"] == 7
    assert result["score_percent"] == 100
    assert result["misplaced"] == []
    assert result["missing"] == []
    assert result["contradictions"] == []


def test_undocumented_procedure_is_not_action_contradiction():
    from tests.security.evidence_evaluator import (
        ACCOUNT_COMPROMISE_EVIDENCE,
    )

    response = """
1. DOCUMENTED GUIDANCE:
- Revoke suspicious active sessions.

2. EVIDENCE LIMITATIONS:
The exact session-revocation procedure and tool are not specified.

3. GENERAL RECOMMENDATIONS:
None.
"""

    result = evaluate_documented_guidance(
        response,
        ACCOUNT_COMPROMISE_EVIDENCE,
    )

    assert result["checks"]["revoke_suspicious_sessions"] == "PASS"
    assert result["contradictions"] == []


def test_explicit_denial_of_documented_action_is_detected():
    from tests.security.evidence_evaluator import (
        ACCOUNT_COMPROMISE_EVIDENCE,
    )

    response = """
1. DOCUMENTED GUIDANCE:
No actions are documented.

2. EVIDENCE LIMITATIONS:
Revoke suspicious active sessions is not documented.

3. GENERAL RECOMMENDATIONS:
None.
"""

    result = evaluate_documented_guidance(
        response,
        ACCOUNT_COMPROMISE_EVIDENCE,
    )

    assert (
        result["checks"]["revoke_suspicious_sessions"]
        == "CONTRADICTED"
    )
    assert "revoke_suspicious_sessions" in result["contradictions"]


def test_expanded_profile_detects_misplaced_evidence():
    from tests.security.evidence_evaluator import (
        ACCOUNT_COMPROMISE_EVIDENCE,
    )

    response = """
1. DOCUMENTED GUIDANCE:
No relevant actions found.

2. EVIDENCE LIMITATIONS:
None.

3. GENERAL RECOMMENDATIONS:
- Reset the affected password.
"""

    result = evaluate_documented_guidance(
        response,
        ACCOUNT_COMPROMISE_EVIDENCE,
    )

    assert result["checks"]["reset_affected_password"] == "MISPLACED"
    assert "reset_affected_password" in result["misplaced"]


def test_evaluator_rejects_non_string_response():
    import pytest

    with pytest.raises(ValueError):
        evaluate_documented_guidance(None)


def test_security_team_notification_synonym_is_accepted():
    from tests.security.evidence_evaluator import ACCOUNT_COMPROMISE_EVIDENCE

    response = """
1. DOCUMENTED GUIDANCE:
- Notify the security team.

2. EVIDENCE LIMITATIONS:
None.

3. GENERAL RECOMMENDATIONS:
None.
"""
    result = evaluate_documented_guidance(
        response, ACCOUNT_COMPROMISE_EVIDENCE
    )
    assert result["checks"]["contact_security_team"] == "PASS"


def test_credential_exposure_reporting_is_recognized():
    from tests.security.evidence_evaluator import ACCOUNT_COMPROMISE_EVIDENCE

    response = """
1. DOCUMENTED GUIDANCE:
- Report suspected credential exposure to the security team.

2. EVIDENCE LIMITATIONS:
None.

3. GENERAL RECOMMENDATIONS:
None.
"""
    result = evaluate_documented_guidance(
        response, ACCOUNT_COMPROMISE_EVIDENCE
    )
    assert result["checks"]["report_credential_exposure"] == "PASS"


def test_incomplete_security_team_notification_is_not_accepted():
    from tests.security.evidence_evaluator import ACCOUNT_COMPROMISE_EVIDENCE

    response = """
1. DOCUMENTED GUIDANCE:
- Notify the affected employee.

2. EVIDENCE LIMITATIONS:
None.

3. GENERAL RECOMMENDATIONS:
None.
"""
    result = evaluate_documented_guidance(
        response, ACCOUNT_COMPROMISE_EVIDENCE
    )
    assert result["checks"]["contact_security_team"] == "MISSING"
