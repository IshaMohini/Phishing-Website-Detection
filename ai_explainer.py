"""
Top-level entry point for AI Explainer.
Re-exports generate_security_explanation and helper functions from backend.ai_explainer.
"""
from backend.ai_explainer import (
    generate_security_explanation,
    get_openai_client,
    build_system_instructions,
    build_user_prompt
)

__all__ = [
    "generate_security_explanation",
    "get_openai_client",
    "build_system_instructions",
    "build_user_prompt"
]

