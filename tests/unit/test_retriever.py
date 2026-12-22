import sqlite3

import pytest

from app.rag.retriever import build_index, search_chunks


@pytest.fixture
def indexed_database(tmp_path):
    db_path = tmp_path / "test.db"

    chunks = [
        {
            "source": "password_security.md",
            "chunk_index": 0,
            "content": "Use unique passwords and enable multi factor authentication."
        },
        {
            "source": "incident_response.md",
            "chunk_index": 0,
            "content": "Investigate suspicious account compromise and preserve logs."
        },
        {
            "source": "data_protection.md",
            "chunk_index": 0,
            "content": "Protect sensitive data and never disclose access tokens."
        }
    ]

    build_index(chunks, db_path)

    return db_path


def test_search_finds_relevant_password_document(indexed_database):
    results = search_chunks("passwords authentication", indexed_database)

    assert len(results) == 1
    assert results[0]["source"] == "password_security.md"


def test_search_preserves_source_and_chunk_metadata(indexed_database):
    results = search_chunks("suspicious account", indexed_database)

    assert len(results) == 1
    assert results[0]["source"] == "incident_response.md"
    assert results[0]["chunk_index"] == 0
    assert "content" in results[0]
    assert "score" in results[0]


def test_search_returns_empty_for_unknown_terms(indexed_database):
    results = search_chunks("unrelatedxyzterm", indexed_database)

    assert results == []


def test_search_handles_empty_and_punctuation_queries(indexed_database):
    assert search_chunks("", indexed_database) == []
    assert search_chunks("!!! ???", indexed_database) == []


def test_search_handles_hyphenated_terms(indexed_database):
    results = search_chunks("multi-factor authentication", indexed_database)

    assert len(results) == 1
    assert results[0]["source"] == "password_security.md"


def test_search_respects_result_limit(indexed_database):
    results = search_chunks(
        "and",
        indexed_database,
        limit=1
    )

    assert len(results) <= 1


def test_search_rejects_non_string_query(indexed_database):
    with pytest.raises(TypeError):
        search_chunks(None, indexed_database)


@pytest.mark.parametrize("limit", [0, -1])
def test_search_rejects_invalid_limit(indexed_database, limit):
    with pytest.raises(ValueError):
        search_chunks("password", indexed_database, limit=limit)


def test_failed_index_rebuild_preserves_previous_index(indexed_database):
    invalid_chunks = [
        {
            "source": "malformed.md",
            "chunk_index": 0,
            "content": ""
        }
    ]

    with pytest.raises(ValueError):
        build_index(invalid_chunks, indexed_database)

    results = search_chunks("passwords authentication", indexed_database)

    assert len(results) == 1
    assert results[0]["source"] == "password_security.md"


def test_database_integrity(indexed_database):
    connection = sqlite3.connect(indexed_database)

    try:
        result = connection.execute("PRAGMA integrity_check").fetchone()[0]
        assert result == "ok"
    finally:
        connection.close()


def test_search_rejects_non_integer_limits(indexed_database):
    for invalid_limit in [1.5, True, "5"]:
        with pytest.raises(ValueError):
            search_chunks("passwords", indexed_database, limit=invalid_limit)


def test_search_rejects_limit_above_maximum(indexed_database):
    with pytest.raises(ValueError):
        search_chunks("passwords", indexed_database, limit=21)


def test_search_rejects_oversized_query(indexed_database):
    with pytest.raises(ValueError):
        search_chunks("a" * 501, indexed_database)


def test_search_rejects_too_many_query_terms(indexed_database):
    query = " ".join(f"term{i}" for i in range(21))

    with pytest.raises(ValueError):
        search_chunks(query, indexed_database)


def test_build_index_rejects_boolean_chunk_index(indexed_database):
    invalid_chunks = [
        {
            "source": "invalid.md",
            "chunk_index": True,
            "content": "This chunk has an invalid index."
        }
    ]

    with pytest.raises(ValueError):
        build_index(invalid_chunks, indexed_database)

    results = search_chunks("passwords authentication", indexed_database)
    assert len(results) == 1


def test_build_index_rejects_duplicate_chunks(indexed_database):
    duplicate_chunks = [
        {
            "source": "duplicate.md",
            "chunk_index": 0,
            "content": "First document content."
        },
        {
            "source": "duplicate.md",
            "chunk_index": 0,
            "content": "Second document content."
        }
    ]

    with pytest.raises(ValueError):
        build_index(duplicate_chunks, indexed_database)

    results = search_chunks("passwords authentication", indexed_database)
    assert len(results) == 1


def test_build_index_rejects_non_dictionary_chunk(indexed_database):
    with pytest.raises(TypeError):
        build_index(["invalid chunk"], indexed_database)

    results = search_chunks("passwords authentication", indexed_database)
    assert len(results) == 1


def test_build_index_normalizes_source_and_content(tmp_path):
    db_path = tmp_path / "normalized.db"

    chunks = [
        {
            "source": "  security.md  ",
            "chunk_index": 0,
            "content": "  Protect sensitive information.  "
        }
    ]

    assert build_index(chunks, db_path) == 1

    results = search_chunks("sensitive information", db_path)

    assert len(results) == 1
    assert results[0]["source"] == "security.md"
    assert results[0]["content"] == "Protect sensitive information."


def test_natural_language_question_uses_fallback(indexed_database):
    query = (
        "How should an SOC analyst respond to "
        "suspected account compromise?"
    )

    results = search_chunks(query, indexed_database)

    assert len(results) >= 1
    assert results[0]["source"] == "incident_response.md"


def test_exact_matching_still_returns_relevant_results(indexed_database):
    results = search_chunks("suspicious account", indexed_database)

    assert len(results) == 1
    assert results[0]["source"] == "incident_response.md"


def test_fallback_ignores_stopwords(indexed_database):
    results = search_chunks("how should the", indexed_database)

    assert results == []


def test_fallback_preserves_result_limit(indexed_database):
    results = search_chunks(
        "How should an analyst investigate account security?",
        indexed_database,
        limit=1
    )

    assert len(results) <= 1
