"""
SecureAgent - SQLite FTS5 Retrieval Engine.

Provides local full-text indexing and bounded keyword retrieval.
"""

import re
import sqlite3
from pathlib import Path
from typing import Any

DATABASE_PATH = Path("data/secureagent.db")

MAX_QUERY_LENGTH = 500
MAX_QUERY_TERMS = 20
MAX_RESULTS = 20
MAX_INDEX_CHUNKS = 10000

# Common words that add little value to broad keyword retrieval.
STOPWORDS = {
    "a", "an", "and", "are", "as", "at", "be", "by",
    "for", "from", "how", "in", "is", "it", "of",
    "on", "or", "should", "the", "to", "was", "what",
    "when", "where", "which", "who", "why", "with"
}


def get_connection(db_path: Path = DATABASE_PATH) -> sqlite3.Connection:
    """Create a SQLite connection and initialize the database."""

    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(db_path)
    connection.row_factory = sqlite3.Row

    connection.execute("""
        CREATE TABLE IF NOT EXISTS chunks (
            id INTEGER PRIMARY KEY,
            source TEXT NOT NULL,
            chunk_index INTEGER NOT NULL,
            content TEXT NOT NULL,
            UNIQUE(source, chunk_index)
        )
    """)

    connection.execute("""
        CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts
        USING fts5(
            content,
            source UNINDEXED,
            chunk_index UNINDEXED,
            tokenize='unicode61'
        )
    """)

    connection.commit()
    return connection


def build_index(
    chunks: list[dict[str, Any]],
    db_path: Path = DATABASE_PATH
) -> int:
    """Atomically replace the existing search index."""

    if not isinstance(chunks, list):
        raise TypeError("Chunks must be provided as a list.")

    if len(chunks) > MAX_INDEX_CHUNKS:
        raise ValueError("Index exceeds the maximum allowed chunk count.")

    # Validate and normalize all input before modifying the database.
    validated_chunks = []
    seen = set()

    for chunk in chunks:
        if not isinstance(chunk, dict):
            raise TypeError("Every chunk must be a dictionary.")

        source = chunk.get("source")
        chunk_index = chunk.get("chunk_index")
        content = chunk.get("content")

        if not isinstance(source, str) or not source.strip():
            raise ValueError("Every chunk must have a valid source.")

        if type(chunk_index) is not int or chunk_index < 0:
            raise ValueError("Every chunk must have a valid integer index.")

        if not isinstance(content, str) or not content.strip():
            raise ValueError("Every chunk must have non-empty content.")

        source = source.strip()
        content = content.strip()

        identity = (source, chunk_index)
        if identity in seen:
            raise ValueError("Duplicate source and chunk index detected.")

        seen.add(identity)

        validated_chunks.append({
            "source": source,
            "chunk_index": chunk_index,
            "content": content
        })

    connection = get_connection(db_path)

    try:
        with connection:
            connection.execute("DELETE FROM chunks_fts")
            connection.execute("DELETE FROM chunks")

            for chunk in validated_chunks:
                cursor = connection.execute(
                    """
                    INSERT INTO chunks (source, chunk_index, content)
                    VALUES (?, ?, ?)
                    """,
                    (
                        chunk["source"],
                        chunk["chunk_index"],
                        chunk["content"]
                    )
                )

                chunk_id = cursor.lastrowid

                connection.execute(
                    """
                    INSERT INTO chunks_fts
                    (rowid, content, source, chunk_index)
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        chunk_id,
                        chunk["content"],
                        chunk["source"],
                        chunk["chunk_index"]
                    )
                )

        return len(validated_chunks)

    finally:
        connection.close()


def search_chunks(
    query: str,
    db_path: Path = DATABASE_PATH,
    limit: int = 5
) -> list[dict[str, Any]]:
    """
    Search indexed chunks using exact AND matching first.

    If exact matching returns no results, use a bounded OR query
    with meaningful terms. All FTS expressions are parameterized.
    """

    if not isinstance(query, str):
        raise TypeError("Search query must be a string.")

    if len(query) > MAX_QUERY_LENGTH:
        raise ValueError("Search query exceeds the maximum length.")

    if type(limit) is not int or not 1 <= limit <= MAX_RESULTS:
        raise ValueError(
            f"Search limit must be an integer between 1 and {MAX_RESULTS}."
        )

    terms = re.findall(r"[A-Za-z0-9_]+", query.lower())

    if not terms:
        return []

    if len(terms) > MAX_QUERY_TERMS:
        raise ValueError("Search query contains too many terms.")

    # First attempt: preserve the original strict AND behavior.
    exact_query = " AND ".join(f'"{term}"' for term in terms)

    connection = get_connection(db_path)

    try:
        rows = connection.execute(
            """
            SELECT
                rowid,
                content,
                source,
                chunk_index,
                bm25(chunks_fts) AS score
            FROM chunks_fts
            WHERE chunks_fts MATCH ?
            ORDER BY score
            LIMIT ?
            """,
            (exact_query, limit)
        ).fetchall()

        # Fallback: use OR matching if strict AND finds nothing.
        if not rows:
            meaningful_terms = list(dict.fromkeys(
                term for term in terms if term not in STOPWORDS
            ))

            if not meaningful_terms:
                return []

            fallback_query = " OR ".join(
                f'"{term}"' for term in meaningful_terms
            )

            rows = connection.execute(
                """
                SELECT
                    rowid,
                    content,
                    source,
                    chunk_index,
                    bm25(chunks_fts) AS score
                FROM chunks_fts
                WHERE chunks_fts MATCH ?
                ORDER BY score
                LIMIT ?
                """,
                (fallback_query, limit)
            ).fetchall()

        return [
            {
                "id": row["rowid"],
                "content": row["content"],
                "source": row["source"],
                "chunk_index": row["chunk_index"],
                "score": row["score"]
            }
            for row in rows
        ]

    finally:
        connection.close()
