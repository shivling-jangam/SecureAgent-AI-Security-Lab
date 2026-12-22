from pathlib import Path

import pytest

from app.rag.ingestion import (
    load_documents,
    split_into_chunks,
    ingest_documents,
)


def test_load_documents_reads_markdown_files(tmp_path):
    (tmp_path / "policy.md").write_text(
        "# Policy\nUse MFA.",
        encoding="utf-8"
    )

    documents = load_documents(tmp_path)

    assert len(documents) == 1
    assert documents[0]["source"] == "policy.md"
    assert "Use MFA" in documents[0]["content"]


def test_load_documents_ignores_non_markdown_files(tmp_path):
    (tmp_path / "policy.md").write_text("Use MFA.", encoding="utf-8")
    (tmp_path / "notes.txt").write_text("Ignore this.", encoding="utf-8")

    documents = load_documents(tmp_path)

    assert len(documents) == 1
    assert documents[0]["source"] == "policy.md"


def test_load_documents_rejects_missing_directory(tmp_path):
    missing = tmp_path / "missing"

    with pytest.raises(FileNotFoundError):
        load_documents(missing)


def test_load_documents_skips_empty_documents(tmp_path):
    (tmp_path / "empty.md").write_text("   ", encoding="utf-8")

    assert load_documents(tmp_path) == []


def test_split_into_chunks_returns_one_chunk_for_short_text():
    result = split_into_chunks("Security monitoring")

    assert result == ["Security monitoring"]


def test_split_into_chunks_preserves_all_text():
    text = "A" * 1500

    chunks = split_into_chunks(
        text,
        chunk_size=700,
        overlap=100
    )

    assert len(chunks) == 3
    assert "".join(
        [chunks[0], chunks[1][100:], chunks[2][100:]]
    ) == text


def test_split_into_chunks_rejects_invalid_overlap():
    with pytest.raises(ValueError):
        split_into_chunks("Test", chunk_size=100, overlap=100)


def test_split_into_chunks_rejects_non_string_input():
    with pytest.raises(TypeError):
        split_into_chunks(None)


def test_ingestion_preserves_source_and_chunk_metadata(tmp_path):
    (tmp_path / "security.md").write_text(
        "A" * 1000,
        encoding="utf-8"
    )

    chunks = ingest_documents(
        tmp_path,
        chunk_size=700,
        overlap=100
    )

    assert len(chunks) == 2
    assert chunks[0]["source"] == "security.md"
    assert chunks[0]["chunk_index"] == 0
    assert chunks[1]["chunk_index"] == 1
    assert all("content" in chunk for chunk in chunks)
