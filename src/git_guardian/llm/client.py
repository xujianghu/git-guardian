"""OpenAI-compatible API client wrapper with tool-calling support."""

from __future__ import annotations

import os
from typing import Any, TYPE_CHECKING

if TYPE_CHECKING:
    from openai import OpenAI as OpenAIClient

_OPENAI_IMPORT_ERROR: str | None = None
try:
    from openai import OpenAI as _OpenAI
except ImportError as exc:
    _OPENAI_IMPORT_ERROR = str(exc)
    _OpenAI = None  # type: ignore[assignment]


class LLMClient:
    """Thin wrapper around the OpenAI client for git-guardian's Tier 3 agent.

    The OpenAI client is imported lazily so the rest of the package remains
    usable even when the ``openai`` dependency is not installed (e.g. when
    running with ``--no-llm``).
    """

    def __init__(
        self,
        model: str | None = None,
        api_key: str | None = None,
        base_url: str | None = None,
    ) -> None:
        if _OpenAI is None:
            raise RuntimeError(
                f"The 'openai' package is required for LLM analysis: "
                f"{_OPENAI_IMPORT_ERROR}"
            )
        self.model = model or os.environ.get("GIT_GUARDIAN_MODEL", "gpt-4o-mini")
        self._client: OpenAIClient = _OpenAI(  # type: ignore[assignment]
            api_key=api_key or os.environ.get("OPENAI_API_KEY", "sk-placeholder"),
            base_url=base_url or os.environ.get("OPENAI_BASE_URL"),
        )

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.1,
        max_tokens: int = 2048,
    ) -> Any:
        """Send a chat completion request and return the response message."""
        kwargs: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if tools:
            kwargs["tools"] = tools
            kwargs["tool_choice"] = "auto"

        response = self._client.chat.completions.create(**kwargs)
        return response.choices[0].message
