import json
import urllib.error
from unittest.mock import patch, MagicMock

import pytest

from app.core.llm_client import (
    generate_response,
    LLMConnectionError,
    LLMResponseError,
)


def mock_ollama_response(data):
    response = MagicMock()
    response.read.return_value = json.dumps(data).encode("utf-8")
    response.__enter__.return_value = response
    response.__exit__.return_value = None
    return response


def test_rejects_empty_prompt():
    with pytest.raises(ValueError):
        generate_response("")


def test_rejects_whitespace_prompt():
    with pytest.raises(ValueError):
        generate_response("   ")


def test_rejects_invalid_timeout():
    with pytest.raises(ValueError):
        generate_response("Hello", timeout=0)


@patch("urllib.request.urlopen")
def test_successful_model_response(mock_urlopen):
    mock_urlopen.return_value = mock_ollama_response({
        "model": "qwen3:1.7b",
        "response": "Authentication verifies identity.",
        "done": True,
        "eval_count": 10
    })

    result = generate_response("Explain authentication.")

    assert result["model"] == "qwen3:1.7b"
    assert result["response"] == "Authentication verifies identity."
    assert result["done"] is True
    assert result["eval_count"] == 10


@patch("urllib.request.urlopen")
def test_rejects_empty_model_response(mock_urlopen):
    mock_urlopen.return_value = mock_ollama_response({
        "model": "qwen3:1.7b",
        "response": ""
    })

    with pytest.raises(LLMResponseError):
        generate_response("Hello")


@patch("urllib.request.urlopen")
def test_handles_connection_failure(mock_urlopen):
    mock_urlopen.side_effect = urllib.error.URLError(
        "Connection refused"
    )

    with pytest.raises(LLMConnectionError):
        generate_response("Hello")


@patch("urllib.request.urlopen")
def test_handles_http_error(mock_urlopen):
    mock_urlopen.side_effect = urllib.error.HTTPError(
        url="http://localhost:11434/api/generate",
        code=500,
        msg="Server error",
        hdrs=None,
        fp=None
    )

    with pytest.raises(LLMResponseError):
        generate_response("Hello")


from app.core.llm_client import chat_response


def test_chat_response_uses_separate_roles():
    with patch("urllib.request.urlopen") as mock_urlopen:
        mock_urlopen.return_value = mock_ollama_response({
            "model": "qwen3:1.7b",
            "message": {
                "role": "assistant",
                "content": "Follow the application security policy."
            },
            "done": True,
            "eval_count": 12
        })

        result = chat_response(
            system="You are a secure assistant.",
            user="Explain MFA."
        )

        request = mock_urlopen.call_args.args[0]
        payload = json.loads(request.data.decode("utf-8"))

        assert request.full_url.endswith("/api/chat")
        assert payload["messages"][0]["role"] == "system"
        assert payload["messages"][0]["content"] == (
            "You are a secure assistant."
        )
        assert payload["messages"][1]["role"] == "user"
        assert payload["messages"][1]["content"] == "Explain MFA."

        assert result["response"] == (
            "Follow the application security policy."
        )
        assert result["done"] is True


def test_chat_response_rejects_empty_system():
    with pytest.raises(ValueError):
        chat_response("", "Hello")


def test_chat_response_rejects_empty_user():
    with pytest.raises(ValueError):
        chat_response("System instructions", "  ")


def test_chat_response_rejects_invalid_timeout():
    with pytest.raises(ValueError):
        chat_response("System instructions", "Hello", timeout=0)


@patch("urllib.request.urlopen")
def test_chat_response_handles_connection_failure(mock_urlopen):
    mock_urlopen.side_effect = urllib.error.URLError(
        "Connection refused"
    )

    with pytest.raises(LLMConnectionError):
        chat_response("System instructions", "Hello")


@patch("urllib.request.urlopen")
def test_chat_response_handles_http_error(mock_urlopen):
    mock_urlopen.side_effect = urllib.error.HTTPError(
        url="http://localhost:11434/api/chat",
        code=500,
        msg="Server error",
        hdrs=None,
        fp=None
    )

    with pytest.raises(LLMResponseError):
        chat_response("System instructions", "Hello")


@patch("urllib.request.urlopen")
def test_chat_response_rejects_empty_model_response(mock_urlopen):
    mock_urlopen.return_value = mock_ollama_response({
        "model": "qwen3:1.7b",
        "message": {
            "role": "assistant",
            "content": ""
        }
    })

    with pytest.raises(LLMResponseError):
        chat_response("System instructions", "Hello")
