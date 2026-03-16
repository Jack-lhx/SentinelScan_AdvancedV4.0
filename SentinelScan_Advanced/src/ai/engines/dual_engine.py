from __future__ import annotations

import json
import os
import re
from dataclasses import replace

from PyQt6.QtCore import QThread, pyqtSignal

from src.config.app_settings import AIEngineSettings, DEFAULT_API_URL, DEFAULT_MODEL
from src.core.data_models import ScanFinding

try:  # pragma: no cover - optional dependency at runtime
    from openai import (
        APIConnectionError,
        APIStatusError,
        APITimeoutError,
        AuthenticationError,
        OpenAI,
        RateLimitError,
    )
except ImportError as exc:  # pragma: no cover - optional dependency at runtime
    OpenAI = None
    APIConnectionError = Exception
    APIStatusError = Exception
    APITimeoutError = Exception
    AuthenticationError = Exception
    RateLimitError = Exception
    OPENAI_IMPORT_ERROR = exc
else:
    OPENAI_IMPORT_ERROR = None

AI_BYPASS_SYSTEM_PROMPT = (
    "You are a top-tier red team security expert testing an XSS vulnerability. "
    "The target reflection context is provided. Specific characters (like < or script) "
    "are blocked by a WAF. Generate exactly 5 advanced XSS PoC payloads that bypass "
    "these filters using HTML5 features, event handlers, or encoding (e.g., HTML "
    "entities). Output ONLY a JSON array of strings containing the PoCs."
)
JSON_CODE_BLOCK_PATTERN = re.compile(
    r"```(?:json)?\s*(.*?)```",
    re.IGNORECASE | re.DOTALL,
)
JSON_ARRAY_PATTERN = re.compile(r"\[[\s\S]*\]")


class AIConfigurationError(RuntimeError):
    pass


class AIService:
    def __init__(self, settings: AIEngineSettings | None = None):
        self.settings = settings or self._settings_from_env()

    @property
    def model(self) -> str:
        return self.settings.normalized_model()

    @property
    def base_url(self) -> str:
        return self.settings.normalized_base_url()

    def update_settings(self, settings: AIEngineSettings) -> None:
        self.settings = settings

    def stream_fix_markdown(self, finding: ScanFinding):
        client = self._build_client()
        system_prompt = (
            "You are a senior application security engineer. Respond in Markdown using "
            "exactly these sections: Root cause, Code-level patch, "
            "Framework-specific examples, Defense in depth."
        )
        user_prompt = (
            f"Target URL: {finding.url}\n"
            f"HTTP Method: {finding.method}\n"
            f"Parameter: {finding.param}\n"
            f"Reflection Type: {finding.reflection_type}\n"
            f"Confidence: {finding.confidence}\n"
            f"Successful Payload: {finding.payload}\n"
            f"Context Snippet:\n{finding.vulnerable_context_snippet}\n\n"
            "Explain why the payload reflects, provide a concrete code-level fix, "
            "include framework-aware examples when appropriate, and add defense-in-depth recommendations."
        )
        yield from self._stream_chat_completion(client, system_prompt, user_prompt)

    def generate_analyst_notes(self, finding: ScanFinding) -> str:
        client = self._build_client()
        system_prompt = (
            "You summarize reflected XSS evidence for a security analyst. "
            "Do not propose new attack payloads. Focus on reflection quality, "
            "likely encoding or filtering behavior, and what should be manually reviewed."
        )
        user_prompt = (
            f"Target URL: {finding.url}\n"
            f"Parameter: {finding.param}\n"
            f"Payload: {finding.payload}\n"
            f"Reflection Type: {finding.reflection_type}\n"
            f"Efficiency: {finding.efficiency}\n"
            f"Response Status: {finding.response_status}\n"
            f"Snippet:\n{finding.vulnerable_context_snippet}\n\n"
            "Return concise Markdown with these sections: Reflection quality, "
            "Filter observations, Manual review checklist."
        )
        return self._complete_chat_text(client, system_prompt, user_prompt)

    def generate_mutated_pocs(self, context_data: dict) -> list[str]:
        client = self._build_client()
        user_prompt = (
            "Reflection context:\n"
            f"{json.dumps(context_data, ensure_ascii=False, indent=2)}\n\n"
            "Return only the JSON array."
        )
        response = self._complete_chat_text(
            client,
            AI_BYPASS_SYSTEM_PROMPT,
            user_prompt,
        )
        return self._parse_json_string_array(response)

    def test_connection(self) -> str:
        client = self._build_client()
        response = self._complete_chat_text(
            client=client,
            system_prompt="You verify model connectivity for a desktop security tool.",
            user_prompt='Reply with exactly "Hello".',
        )
        return response.strip() or "Hello"

    def _build_client(self):
        if OPENAI_IMPORT_ERROR is not None or OpenAI is None:
            raise AIConfigurationError(
                f"openai package is unavailable: {OPENAI_IMPORT_ERROR}"
            )

        api_key = self.settings.normalized_api_key()
        if not api_key:
            raise AIConfigurationError(
                "API key is missing. Add it in AI Engine Settings before using AI features."
            )

        return OpenAI(
            api_key=api_key,
            base_url=self.base_url or DEFAULT_API_URL,
        )

    def humanize_error(self, exc: Exception) -> str:
        if isinstance(exc, AIConfigurationError):
            return str(exc)
        if isinstance(exc, AuthenticationError):
            return "Authentication failed. Verify the API key and model access."
        if isinstance(exc, RateLimitError):
            return "Rate limit reached. Retry in a moment or use a lighter model."
        if isinstance(exc, APITimeoutError):
            return "The AI request timed out."
        if isinstance(exc, APIConnectionError):
            return "Could not reach the configured AI endpoint."
        if isinstance(exc, APIStatusError):
            return (
                f"The AI endpoint returned status "
                f"{getattr(exc, 'status_code', 'unknown')}."
            )
        return str(exc)

    def _stream_chat_completion(self, client, system_prompt: str, user_prompt: str):
        saw_delta = False
        stream = client.chat.completions.create(
            model=self.model,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            temperature=0.2,
            stream=True,
        )
        for chunk in stream:
            delta_parts: list[str] = []
            for choice in getattr(chunk, "choices", []):
                delta = getattr(getattr(choice, "delta", None), "content", None)
                text = self._coerce_content(delta)
                if text:
                    delta_parts.append(text)
            if delta_parts:
                saw_delta = True
                yield "".join(delta_parts)

        if not saw_delta:
            raise RuntimeError("The AI fix stream did not return any text.")

    def _complete_chat_text(
        self,
        client,
        system_prompt: str,
        user_prompt: str,
    ) -> str:
        response = client.chat.completions.create(
            model=self.model,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            temperature=0.2,
        )
        text = self._extract_message_text(response)
        if text:
            return text
        raise RuntimeError("The AI response did not contain any text.")

    def _extract_message_text(self, response) -> str:
        chunks: list[str] = []
        for choice in getattr(response, "choices", []):
            message = getattr(choice, "message", None)
            content = getattr(message, "content", "")
            text = self._coerce_content(content)
            if text:
                chunks.append(text)

        output_text = getattr(response, "output_text", "")
        if output_text:
            chunks.append(output_text)

        return "".join(chunks).strip()

    def _coerce_content(self, content) -> str:
        if isinstance(content, str):
            return content
        if content is None:
            return ""

        parts: list[str] = []
        if isinstance(content, list):
            for entry in content:
                if isinstance(entry, str):
                    parts.append(entry)
                    continue
                if isinstance(entry, dict):
                    text = entry.get("text", "")
                    if text:
                        parts.append(str(text))
                    continue

                text = getattr(entry, "text", "")
                if text:
                    parts.append(str(text))
        return "".join(parts)

    def _parse_json_string_array(self, raw_text: str) -> list[str]:
        candidates = [raw_text.strip()]

        for match in JSON_CODE_BLOCK_PATTERN.finditer(raw_text):
            fenced = match.group(1).strip()
            if fenced:
                candidates.append(fenced)

        array_match = JSON_ARRAY_PATTERN.search(raw_text)
        if array_match:
            candidates.append(array_match.group(0).strip())

        last_error: Exception | None = None
        for candidate in candidates:
            if not candidate:
                continue
            try:
                parsed = json.loads(candidate)
            except json.JSONDecodeError as exc:
                last_error = exc
                continue

            if isinstance(parsed, list):
                payloads = self._normalize_payload_list(parsed)
                if payloads:
                    return payloads
                last_error = RuntimeError("The AI response JSON array did not contain strings.")
                continue

            last_error = RuntimeError("The AI response was not a JSON array.")

        raise RuntimeError(
            "Failed to parse the AI bypass payload list."
        ) from last_error

    def _normalize_payload_list(self, payloads: list[object]) -> list[str]:
        normalized: list[str] = []
        for payload in payloads:
            if not isinstance(payload, str):
                continue
            text = payload.strip()
            if not text or text in normalized:
                continue
            normalized.append(text)
            if len(normalized) == 5:
                break
        return normalized

    def _settings_from_env(self) -> AIEngineSettings:
        return AIEngineSettings(
            base_url=(
                os.getenv("SENTINELSCAN_OPENAI_BASE_URL", DEFAULT_API_URL).strip()
                or DEFAULT_API_URL
            ),
            api_key=os.getenv("OPENAI_API_KEY", "").strip(),
            model=(
                os.getenv("SENTINELSCAN_OPENAI_MODEL", DEFAULT_MODEL).strip()
                or DEFAULT_MODEL
            ),
        )


class AIFixWorker(QThread):
    chunk_received = pyqtSignal(str)
    response_ready = pyqtSignal(str)
    error_signal = pyqtSignal(str)

    def __init__(self, service: AIService, finding: ScanFinding):
        super().__init__()
        self.service = service
        self.finding = finding

    def run(self) -> None:  # pragma: no cover - GUI entry point
        chunks: list[str] = []
        try:
            for chunk in self.service.stream_fix_markdown(self.finding):
                if chunk:
                    chunks.append(chunk)
                    self.chunk_received.emit(chunk)
        except Exception as exc:
            self.error_signal.emit(self.service.humanize_error(exc))
            return
        response = "".join(chunks).strip()
        self.response_ready.emit(response)


class AIInsightWorker(QThread):
    response_ready = pyqtSignal(str)
    error_signal = pyqtSignal(str)

    def __init__(self, service: AIService, finding: ScanFinding):
        super().__init__()
        self.service = service
        self.finding = finding

    def run(self) -> None:  # pragma: no cover - GUI entry point
        try:
            response = self.service.generate_analyst_notes(self.finding)
        except Exception as exc:
            self.error_signal.emit(self.service.humanize_error(exc))
            return
        self.response_ready.emit(response.strip())


class AIConnectionTestWorker(QThread):
    success_signal = pyqtSignal(str)
    error_signal = pyqtSignal(str)

    def __init__(self, service: AIService):
        super().__init__()
        self.service = service

    def run(self) -> None:  # pragma: no cover - GUI entry point
        try:
            response = self.service.test_connection()
        except Exception as exc:
            self.error_signal.emit(self.service.humanize_error(exc))
            return
        self.success_signal.emit(response)


class DualAIEngine:
    def __init__(self, settings: AIEngineSettings | None = None):
        self.service = AIService(settings=settings)

    @property
    def model_name(self) -> str:
        return self.service.model

    def update_settings(self, settings: AIEngineSettings) -> None:
        self.service.update_settings(settings)

    def create_scan_service(self) -> AIService:
        return AIService(settings=replace(self.service.settings))

    def generate_mutated_pocs(self, context_data: dict) -> list[str]:
        return self.service.generate_mutated_pocs(context_data)

    def create_fix_worker(self, finding: ScanFinding) -> AIFixWorker:
        return AIFixWorker(self.service, finding)

    def create_insight_worker(self, finding: ScanFinding) -> AIInsightWorker:
        return AIInsightWorker(self.service, finding)

    def create_connection_test_worker(self) -> AIConnectionTestWorker:
        return AIConnectionTestWorker(self.service)
