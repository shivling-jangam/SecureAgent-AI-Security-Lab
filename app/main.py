"""
SecureAgent - Main Application
"""

from fastapi import FastAPI

from app.api.routes import router

app = FastAPI(
    title="SecureAgent",
    description=(
        "Local AI Application Security Testing "
        "and Defense Platform"
    ),
    version="0.1.0"
)

app.include_router(router)


@app.get("/")
def root():
    return {
        "project": "SecureAgent",
        "message": "AI Security Testing Platform",
        "documentation": "/docs",
        "health_check": "/health"
    }
