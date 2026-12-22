"""
SecureAgent - RAG Document Ingestion

Loads Markdown documents and splits them into traceable chunks.
"""

from pathlib import Path
from typing import Any


DOCUMENTS_DIR = Path("sample_data/documents")

DEFAULT_CHUNK_SIZE = 700
DEFAULT_OVERLAP = 100
MAX_DOCUMENT_BYTES = 1_000_000


def load_documents(directory: Path = DOCUMENTS_DIR) -> list[dict[str, Any]]:
    """Load Markdown documents from a directory."""

    if not directory.exists():
        raise FileNotFoundError(f"Document directory not found: {directory}")

    documents = []

    for path in sorted(directory.glob("*.md")):
        # Symlinks could pull files from outside the corpus directory.
        if path.is_symlink() or not path.is_file():
            continue

        if path.stat().st_size > MAX_DOCUMENT_BYTES:
            raise ValueError(f"Document is too large: {path.name}")

        content = path.read_text(encoding="utf-8").strip()

        if not content:
            continue

        documents.append({
            "source": path.name,
            "content": content
        })

    return documents


def split_into_chunks(
    text: str,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    overlap: int = DEFAULT_OVERLAP
) -> list[str]:
    """Split text into overlapping character-based chunks."""

    if not isinstance(text, str):
        raise TypeError("Document text must be a string.")

    if chunk_size <= 0:
        raise ValueError("Chunk size must be greater than zero.")

    if overlap < 0 or overlap >= chunk_size:
        raise ValueError("Overlap must be non-negative and smaller than chunk size.")

    text = text.strip()

    if not text:
        return []

    chunks = []
    start = 0

    while start < len(text):
        end = min(start + chunk_size, len(text))
        chunk = text[start:end].strip()

        if chunk:
            chunks.append(chunk)

        if end == len(text):
            break

        start = end - overlap

    return chunks


def ingest_documents(
    directory: Path = DOCUMENTS_DIR,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    overlap: int = DEFAULT_OVERLAP
) -> list[dict[str, Any]]:
    """Load documents and return traceable chunks."""

    documents = load_documents(directory)
    all_chunks = []

    for document in documents:
        chunks = split_into_chunks(
            document["content"],
            chunk_size=chunk_size,
            overlap=overlap
        )

        for index, chunk in enumerate(chunks):
            all_chunks.append({
                "source": document["source"],
                "chunk_index": index,
                "content": chunk
            })

    return all_chunks
