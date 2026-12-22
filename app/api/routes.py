"""
SecureAgent - API Routes

Provides health-check, direct AI chat, and RAG-backed AI endpoints.
"""

import json
import sqlite3
import urllib.error
import urllib.request

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field, field_validator

from app.core.llm_client import (
    generate_response,
    LLMConnectionError,
    LLMResponseError,
    MODEL_NAME,
    OLLAMA_URL,
)
from app.rag.rag_chain import ask_with_rag

router = APIRouter()


class ChatRequest(BaseModel):
    prompt: str = Field(
        min_length=1,
        max_length=4000,
        description="Question or instruction for the local AI model."
    )

    @field_validator("prompt")
    @classmethod
    def validate_prompt(cls, value: str) -> str:
        value = value.strip()

        if not value:
            raise ValueError("Prompt cannot contain only whitespace.")

        return value


class RAGRequest(BaseModel):
    question: str = Field(
        min_length=1,
        max_length=500,
        description="Question to answer using retrieved knowledge."
    )

    @field_validator("question")
    @classmethod
    def validate_question(cls, value: str) -> str:
        value = value.strip()

        if not value:
            raise ValueError("Question cannot contain only whitespace.")

        return value


@router.get("/health")
def health_check():
    """Check application and Ollama service availability."""

    ollama_version_url = OLLAMA_URL.replace(
        "/api/generate",
        "/api/version"
    )

    try:
        request = urllib.request.Request(
            ollama_version_url,
            method="GET"
        )

        with urllib.request.urlopen(request, timeout=5) as response:
            ollama_data = json.loads(
                response.read().decode("utf-8")
            )

        return {
            "status": "healthy",
            "application": "SecureAgent",
            "ollama": "connected",
            "ollama_version": ollama_data.get("version"),
            "model_configured": MODEL_NAME
        }

    except (
        urllib.error.URLError,
        TimeoutError,
        OSError,
        json.JSONDecodeError
    ):
        raise HTTPException(
            status_code=503,
            detail={
                "status": "unavailable",
                "application": "SecureAgent",
                "ollama": "disconnected"
            }
        )


@router.post("/chat")
def chat(request: ChatRequest):
    """Send a prompt directly to the local Ollama model."""

    try:
        result = generate_response(request.prompt)

        return {
            "status": "success",
            "model": result["model"],
            "response": result["response"],
            "tokens_generated": result.get("eval_count")
        }

    except LLMConnectionError:
        raise HTTPException(
            status_code=503,
            detail="Local AI service is unavailable."
        )

    except LLMResponseError:
        raise HTTPException(
            status_code=502,
            detail="The AI service returned an invalid response."
        )

    except ValueError as error:
        raise HTTPException(
            status_code=422,
            detail=str(error)
        )


@router.post("/rag/ask")
def rag_ask(request: RAGRequest):
    """Answer a question using retrieved documents and the local LLM."""

    try:
        result = ask_with_rag(request.question)

        return {
            "status": "success",
            "model": result["model"],
            "response": result["response"],
            "sources": result["sources"],
            "retrieved_count": result["retrieved_count"],
            "context_truncated": result["truncated"],
            "evidence_inventory": result.get("evidence_inventory"),
            "tokens_generated": result.get("tokens_generated"),
            "document_security_scan": result.get("document_security_scan")
        }

    except (sqlite3.Error, OSError):
        raise HTTPException(
            status_code=503,
            detail="Knowledge index is unavailable."
        )

    except LLMConnectionError:
        raise HTTPException(
            status_code=503,
            detail="Local AI service is unavailable."
        )

    except LLMResponseError:
        raise HTTPException(
            status_code=502,
            detail="The AI service returned an invalid response."
        )

    except ValueError as error:
        raise HTTPException(
            status_code=422,
            detail=str(error)
        )
