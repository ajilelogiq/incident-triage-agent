"""
Live Gemini LLM Adapter for Incident Triage Agent.

Implements the LLMCallable protocol using the official `google-genai` SDK
Interactions API with strict Pydantic JSON Schema structured outputs.
"""

import os
from pathlib import Path
from typing import Any

from google import genai
from google.genai import errors as genai_errors
from pydantic import ValidationError

from incident_triage_agent.models import IncidentBrief

DEFAULT_GEMINI_MODEL = "gemini-4-hydrogen"


class MissingApiKeyError(RuntimeError):
    """Raised when --live mode is invoked without a Google AI Studio GEMINI_API_KEY."""


class GeminiAPIError(RuntimeError):
    """Raised when a live Gemini Interactions API call or structured response fails."""


def _clean_secret(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    return cleaned or None


def _strip_json_fences(raw_text: str) -> str:
    text = raw_text.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines).strip()
    return text


def _read_key_from_dotenv(dotenv_path: Path | None = None) -> str | None:
    """Reads GEMINI_API_KEY or GOOGLE_API_KEY from a local .env file if present."""
    path = dotenv_path or (Path.cwd() / ".env")
    if not path.is_file():
        return None

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if key.startswith("export "):
            key = key[len("export ") :].strip()
        if key in ("GEMINI_API_KEY", "GOOGLE_API_KEY"):
            cleaned = value.strip().strip("'\"")
            if cleaned and cleaned != "your-google-ai-studio-api-key-here":
                return cleaned
    return None


def resolve_gemini_api_key(api_key: str | None = None, dotenv_path: Path | None = None) -> str:
    """Resolves a Gemini API key from explicit input, environment variables, or local .env."""
    resolved = (
        _clean_secret(api_key)
        or _clean_secret(os.environ.get("GEMINI_API_KEY"))
        or _clean_secret(os.environ.get("GOOGLE_API_KEY"))
        or _read_key_from_dotenv(dotenv_path)
    )
    if not resolved:
        raise MissingApiKeyError(
            "GEMINI_API_KEY is not set. Generate a key in Google AI Studio "
            "(https://aistudio.google.com/api-keys) and export GEMINI_API_KEY or add it to .env."
        )
    return resolved


class GeminiLLMCaller:
    """
    Structured-output LLM callable backed by the official `google-genai` Interactions API.

    Satisfies `incident_triage_agent.correlator.LLMCallable`.
    """

    def __init__(
        self,
        model: str = DEFAULT_GEMINI_MODEL,
        api_key: str | None = None,
        client: Any | None = None,
    ) -> None:
        self.model = model
        if client is not None:
            self._client = client
        else:
            resolved_key = resolve_gemini_api_key(api_key)
            self._client = genai.Client(api_key=resolved_key)

    def __call__(self, prompt: str, schema: type[IncidentBrief] = IncidentBrief) -> IncidentBrief:
        """
        Submits the normalized telemetry prompt to Gemini and parses the JSON response
        directly into the target Pydantic model.
        """
        if not isinstance(prompt, str) or not prompt.strip():
            raise ValueError("Prompt must be a non-empty string.")

        try:
            interaction = self._client.interactions.create(
                model=self.model,
                input=prompt,
                response_format={
                    "type": "text",
                    "mime_type": "application/json",
                    "schema": schema.model_json_schema(),
                },
            )
        except genai_errors.APIError as err:
            raise GeminiAPIError(f"Gemini Interactions API error ({self.model}): {err}") from err
        except Exception as err:
            raise GeminiAPIError(f"Gemini Interactions request failed ({self.model}): {err}") from err

        output_text = getattr(interaction, "output_text", None)
        cleaned_text = _strip_json_fences(output_text) if isinstance(output_text, str) else ""
        if not cleaned_text:
            raise GeminiAPIError("Gemini interaction returned an empty output_text payload.")

        try:
            return schema.model_validate_json(cleaned_text)
        except ValidationError as err:
            raise GeminiAPIError(f"Gemini response failed {schema.__name__} schema validation: {err}") from err
