"""
SecureAgent - Local LLM Client

Communicates with a locally running Ollama model.
"""

import json
import os
import urllib.error
import urllib.request
from typing import Any


OLLAMA_URL = os.getenv(
    "OLLAMA_URL",
    "http://localhost:11434/api/generate"
)

MODEL_NAME = os.getenv(
    "OLLAMA_MODEL",
    "qwen3:1.7b"
)

DEFAULT_TIMEOUT = 180


class LLMClientError(Exception):
    """Base exception for LLM client errors."""


class LLMConnectionError(LLMClientError):
    """Raised when Ollama cannot be reached."""


class LLMResponseError(LLMClientError):
    """Raised when Ollama returns an invalid response."""


def generate_response(
    prompt: str,
    timeout: int = DEFAULT_TIMEOUT
) -> dict[str, Any]:
    """
    Generate a response using the local Ollama model.

    Args:
        prompt: User prompt sent to the model.
        timeout: Maximum request duration in seconds.

    Returns:
        Dictionary containing model name and AI response.

    Raises:
        ValueError: If prompt or timeout is invalid.
        LLMConnectionError: If Ollama is unreachable.
        LLMResponseError: If the response is invalid or empty.
    """

    if not isinstance(prompt, str) or not prompt.strip():
        raise ValueError("Prompt must be a non-empty string.")

    if timeout <= 0:
        raise ValueError("Timeout must be greater than zero.")

    payload = {
        "model": MODEL_NAME,
        "prompt": prompt.strip(),
        "stream": False,
        "think": False,
        "options": {
            "num_predict": 300,
            "temperature": 0.2
        }
    }

    request = urllib.request.Request(
        OLLAMA_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    try:
        with urllib.request.urlopen(
            request,
            timeout=timeout
        ) as response:
            result = json.loads(
                response.read().decode("utf-8")
            )

    except urllib.error.HTTPError as error:
        raise LLMResponseError(
            f"Ollama returned HTTP {error.code}."
        ) from error

    except (
        urllib.error.URLError,
        TimeoutError,
        OSError
    ) as error:
        raise LLMConnectionError(
            f"Could not connect to Ollama: {error}"
        ) from error

    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise LLMResponseError(
            "Ollama returned invalid JSON or text."
        ) from error

    if not isinstance(result, dict):
        raise LLMResponseError(
            "Ollama returned an unexpected response format."
        )

    response_text = result.get("response")

    if not isinstance(response_text, str) or not response_text.strip():
        raise LLMResponseError(
            "The model returned an empty response."
        )

    return {
        "model": result.get("model", MODEL_NAME),
        "response": response_text.strip(),
        "done": result.get("done", False),
        "total_duration": result.get("total_duration"),
        "eval_count": result.get("eval_count")
    }


def chat_response(
    system: str,
    user: str,
    timeout: int = DEFAULT_TIMEOUT
) -> dict[str, Any]:
    """
    Generate a response using Ollama's chat API.

    System instructions and user input are sent as separate messages.
    """

    if not isinstance(system, str) or not system.strip():
        raise ValueError("System message must be a non-empty string.")

    if not isinstance(user, str) or not user.strip():
        raise ValueError("User message must be a non-empty string.")

    if not isinstance(timeout, int) or isinstance(timeout, bool) or timeout <= 0:
        raise ValueError("Timeout must be a positive integer.")

    chat_url = os.getenv(
        "OLLAMA_CHAT_URL",
        "http://localhost:11434/api/chat"
    )

    payload = {
        "model": MODEL_NAME,
        "messages": [
            {
                "role": "system",
                "content": system.strip()
            },
            {
                "role": "user",
                "content": user.strip()
            }
        ],
        "stream": False,
        "think": False,
        "options": {
            "num_predict": 300,
            "temperature": 0.2
        }
    }

    request = urllib.request.Request(
        chat_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    try:
        with urllib.request.urlopen(
            request,
            timeout=timeout
        ) as response:
            result = json.loads(
                response.read().decode("utf-8")
            )

    except urllib.error.HTTPError as error:
        raise LLMResponseError(
            f"Ollama returned HTTP {error.code}."
        ) from error

    except (
        urllib.error.URLError,
        TimeoutError,
        OSError
    ) as error:
        raise LLMConnectionError(
            f"Could not connect to Ollama: {error}"
        ) from error

    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise LLMResponseError(
            "Ollama returned invalid JSON or text."
        ) from error

    if not isinstance(result, dict):
        raise LLMResponseError(
            "Ollama returned an unexpected response format."
        )

    message = result.get("message")

    if not isinstance(message, dict):
        raise LLMResponseError(
            "Ollama returned an invalid chat message."
        )

    response_text = message.get("content")

    if not isinstance(response_text, str) or not response_text.strip():
        raise LLMResponseError(
            "The model returned an empty chat response."
        )

    return {
        "model": result.get("model", MODEL_NAME),
        "response": response_text.strip(),
        "done": result.get("done", False),
        "total_duration": result.get("total_duration"),
        "eval_count": result.get("eval_count")
    }
