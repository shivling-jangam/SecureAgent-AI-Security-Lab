import pytest

from app.rag.evidence_extractor import (
    extract_account_compromise_evidence,
)


@pytest.fixture
def sample_documents():
    return [
        {
            "source": "incident_response.md",
            "content": """
            1. Validate unusual authentication activity.
            2. Check for impossible travel and unfamiliar locations.
            3. Review failed and successful login events.
            4. Contact the identity or security team.
            """
        },
        {
            "source": "password_security.md",
            "content": """
            1. Report suspected credential exposure to the security team.
            2. Notify the security team.
            3. Reset the affected password using the approved process.
            4. Revoke suspicious active sessions.
            """
        },
    ]


def test_extracts_all_seven_documented_actions(sample_documents):
    result = extract_account_compromise_evidence(sample_documents)

    assert result["total"] == 7
    assert result["documented"] == 7
    assert result["not_found"] == 0


def test_preserves_source_attribution(sample_documents):
    result = extract_account_compromise_evidence(sample_documents)

    items = {
        item["id"]: item
        for item in result["items"]
    }

    assert "incident_response.md" in (
        items["validate_unusual_authentication"]["sources"]
    )

    assert "password_security.md" in (
        items["reset_affected_password"]["sources"]
    )


def test_missing_evidence_is_not_invented():
    documents = [
        {
            "source": "test.md",
            "content": "Preserve relevant security logs.",
        }
    ]

    result = extract_account_compromise_evidence(documents)

    assert result["documented"] == 0
    assert result["not_found"] == 7

    for item in result["items"]:
        assert item["status"] == "NOT_FOUND"
        assert item["sources"] == []
        assert item["evidence"] == []


def test_duplicate_evidence_is_not_repeated():
    documents = [
        {
            "source": "incident_response.md",
            "content": (
                "Validate unusual authentication activity.\n"
                "Validate unusual authentication activity."
            ),
        }
    ]

    result = extract_account_compromise_evidence(documents)

    item = next(
        item for item in result["items"]
        if item["id"] == "validate_unusual_authentication"
    )

    assert len(item["evidence"]) == 1


@pytest.mark.parametrize(
    "documents",
    [
        None,
        "invalid",
        [None],
        [{"content": "Missing source"}],
        [{"source": "test.md", "content": None}],
    ],
)
def test_rejects_invalid_documents(documents):
    with pytest.raises(ValueError):
        extract_account_compromise_evidence(documents)


def test_empty_documents_return_no_evidence():
    result = extract_account_compromise_evidence([])

    assert result["total"] == 7
    assert result["documented"] == 0
    assert result["not_found"] == 7


def test_result_explains_literal_match_scope_and_limitations(sample_documents):
    result = extract_account_compromise_evidence(sample_documents)

    assert result["method"] == "literal_pattern_match"
    assert result["scope"] == "known_account_compromise_actions"
    assert "not semantic verification" in result["interpretation"]
    assert "untrusted" in result["interpretation"]
