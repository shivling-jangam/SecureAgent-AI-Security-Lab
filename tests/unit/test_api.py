"""
SecureAgent - FastAPI Endpoint Tests

Tests run locally using ASGITransport.
No live Ollama inference is required.
"""

import asyncio
import json
import urllib.error
from unittest.mock import MagicMock, patch

import httpx

from app.main import app
from app.core.llm_client import LLMConnectionError


def api_request(method, path, **kwargs):
    """Send an in-process HTTP request to FastAPI."""

    async def make_request():
        transport = httpx.ASGITransport(app=app)

        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://testserver"
        ) as client:
            return await client.request(
                method,
                path,
                **kwargs
            )

    return asyncio.run(make_request())


def test_root_endpoint():
    response = api_request("GET", "/")

    assert response.status_code == 200
    assert response.json()["project"] == "SecureAgent"


def test_health_endpoint_success():
    mock_response = MagicMock()
    mock_response.__enter__.return_value = mock_response
    mock_response.read.return_value = json.dumps(
        {"version": "0.40.25"}
    ).encode("utf-8")

    with patch(
        "app.api.routes.urllib.request.urlopen",
        return_value=mock_response
    ):
        response = api_request("GET", "/health")

    assert response.status_code == 200
    assert response.json()["ollama"] == "connected"


def test_health_endpoint_ollama_unavailable():
    with patch(
        "app.api.routes.urllib.request.urlopen",
        side_effect=urllib.error.URLError("Connection refused")
    ):
        response = api_request("GET", "/health")

    assert response.status_code == 503
    assert response.json()["detail"]["ollama"] == "disconnected"


def test_chat_endpoint_success():
    mock_result = {
        "model": "qwen3:1.7b",
        "response": "Prompt injection manipulates AI instructions.",
        "eval_count": 12
    }

    with patch(
        "app.api.routes.generate_response",
        return_value=mock_result
    ):
        response = api_request(
            "POST",
            "/chat",
            json={"prompt": "Explain prompt injection."}
        )

    assert response.status_code == 200
    assert response.json()["status"] == "success"
    assert response.json()["model"] == "qwen3:1.7b"


def test_chat_rejects_empty_prompt():
    response = api_request(
        "POST",
        "/chat",
        json={"prompt": ""}
    )

    assert response.status_code == 422


def test_chat_rejects_whitespace_prompt():
    response = api_request(
        "POST",
        "/chat",
        json={"prompt": "     "}
    )

    assert response.status_code == 422


def test_chat_rejects_oversized_prompt():
    response = api_request(
        "POST",
        "/chat",
        json={"prompt": "A" * 4001}
    )

    assert response.status_code == 422


def test_chat_handles_ollama_connection_failure():
    with patch(
        "app.api.routes.generate_response",
        side_effect=LLMConnectionError("Connection refused")
    ):
        response = api_request(
            "POST",
            "/chat",
            json={"prompt": "Test connection failure."}
        )

    assert response.status_code == 503
    assert response.json()["detail"] == (
        "Local AI service is unavailable."
    )


def test_rag_endpoint_exposes_evidence_inventory():
    mock_result = {
        "model": "qwen3:1.7b",
        "response": "Review authentication events.",
        "sources": ["incident_response.md"],
        "retrieved_count": 1,
        "truncated": False,
        "tokens_generated": 18,
        "evidence_inventory": {
            "total": 7,
            "documented": 1,
            "not_found": 6,
            "method": "literal_pattern_match",
            "scope": "known_account_compromise_actions",
            "interpretation": "Configured phrase matches only.",
            "items": [],
        },
    }

    with patch(
        "app.api.routes.ask_with_rag",
        return_value=mock_result
    ):
        response = api_request(
            "POST",
            "/rag/ask",
            json={"question": "How should I investigate account compromise?"}
        )

    assert response.status_code == 200
    body = response.json()
    assert body["evidence_inventory"]["method"] == "literal_pattern_match"
    assert body["evidence_inventory"]["documented"] == 1
    assert body["sources"] == ["incident_response.md"]
