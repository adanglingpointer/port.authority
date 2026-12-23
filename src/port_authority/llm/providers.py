"""Bring-your-own-key LLM providers, implemented with the standard library only.

Supported: Anthropic, OpenAI, Google Gemini, Ollama (local, no key) and any
OpenAI-compatible endpoint (OpenRouter, Groq, Together, vLLM, LM Studio, llama.cpp server...).
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Callable, Dict, Optional
from urllib.parse import quote, urlparse

from .. import __version__
from ..netfetch import open_url

Transport = Callable[[str, Dict[str, str], dict, int], dict]


class LLMError(RuntimeError):
    pass


@dataclass
class LLMResult:
    text: str
    input_tokens: Optional[int] = None  # as reported by the provider; None if it didn't say
    output_tokens: Optional[int] = None


def _int(value) -> Optional[int]:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def post_json(url: str, headers: Dict[str, str], body: dict, timeout: int) -> dict:
    host = urlparse(url).netloc
    req = urllib.request.Request(  # noqa: S310 - URL scheme is validated in Provider.__init__
        url,
        data=json.dumps(body).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json", "User-Agent": f"port-authority/{__version__}", **headers},
    )
    try:
        with open_url(req, timeout=timeout) as resp:
            raw = resp.read(2_000_000)
    except urllib.error.HTTPError as exc:
        detail = exc.read(400).decode("utf-8", "replace")
        raise LLMError(f"HTTP {exc.code} from {host}: {detail}") from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise LLMError(f"request to {host} failed: {exc}") from None
    try:
        return json.loads(raw.decode("utf-8"))
    except ValueError:
        raise LLMError(f"invalid JSON from {host}") from None


class Provider:
    name = "base"
    needs_key = True
    default_base_url = ""

    def __init__(
        self,
        model: str,
        api_key: Optional[str] = None,
        base_url: str = "",
        timeout: int = 20,
        transport: Transport = post_json,
    ) -> None:
        if self.needs_key and not api_key:
            raise LLMError(
                f"no API key for provider '{self.name}'. Set one with: sudo port-authority llm set-key {self.name}"
            )
        self.model = model
        self.api_key = api_key
        self.base_url = (base_url or self.default_base_url).rstrip("/")
        if urlparse(self.base_url).scheme not in ("http", "https"):
            raise LLMError(f"llm.base_url must be http(s), got {self.base_url!r}")
        self.timeout = timeout
        self.transport = transport

    def complete_usage(self, system: str, user: str, max_tokens: int = 1024) -> LLMResult:  # pragma: no cover
        raise NotImplementedError

    def complete(self, system: str, user: str, max_tokens: int = 1024) -> str:
        return self.complete_usage(system, user, max_tokens).text

    def __repr__(self) -> str:  # never include the key
        return f"<{type(self).__name__} model={self.model!r} base_url={self.base_url!r}>"


class AnthropicProvider(Provider):
    name = "anthropic"
    default_base_url = "https://api.anthropic.com"

    def complete_usage(self, system: str, user: str, max_tokens: int = 1024) -> LLMResult:
        resp = self.transport(
            f"{self.base_url}/v1/messages",
            {"x-api-key": self.api_key or "", "anthropic-version": "2023-06-01"},
            {
                "model": self.model,
                "max_tokens": max_tokens,
                "system": system,
                "messages": [{"role": "user", "content": user}],
            },
            self.timeout,
        )
        try:
            text = "".join(b.get("text", "") for b in resp["content"] if b.get("type") == "text")
        except (KeyError, TypeError):
            raise LLMError("unexpected response shape from Anthropic") from None
        usage = resp.get("usage") or {}
        return LLMResult(text, _int(usage.get("input_tokens")), _int(usage.get("output_tokens")))


class OpenAIProvider(Provider):
    name = "openai"
    default_base_url = "https://api.openai.com/v1"
    json_mode = True

    def _body(self, system: str, user: str, max_tokens: int) -> dict:
        body = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "max_completion_tokens": max_tokens,
        }
        if self.json_mode:
            body["response_format"] = {"type": "json_object"}
        return body

    def complete_usage(self, system: str, user: str, max_tokens: int = 1024) -> LLMResult:
        headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}
        resp = self.transport(f"{self.base_url}/chat/completions", headers, self._body(system, user, max_tokens),
                              self.timeout)
        try:
            text = resp["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, TypeError):
            raise LLMError(f"unexpected response shape from {self.name}") from None
        usage = resp.get("usage") or {}
        return LLMResult(text, _int(usage.get("prompt_tokens")), _int(usage.get("completion_tokens")))


class OpenAICompatibleProvider(OpenAIProvider):
    """Any server implementing /chat/completions. Key optional (local servers often need none)."""

    name = "openai_compatible"
    needs_key = False
    json_mode = False

    def _body(self, system: str, user: str, max_tokens: int) -> dict:
        return {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "max_tokens": max_tokens,
            "temperature": 0,
        }


class GeminiProvider(Provider):
    name = "gemini"
    default_base_url = "https://generativelanguage.googleapis.com/v1beta"

    def complete_usage(self, system: str, user: str, max_tokens: int = 1024) -> LLMResult:
        model = self.model if self.model.startswith("models/") else f"models/{self.model}"
        resp = self.transport(
            f"{self.base_url}/{quote(model, safe='/')}:generateContent",
            {"x-goog-api-key": self.api_key or ""},
            {
                "systemInstruction": {"parts": [{"text": system}]},
                "contents": [{"role": "user", "parts": [{"text": user}]}],
                "generationConfig": {"responseMimeType": "application/json", "maxOutputTokens": max_tokens,
                                     "temperature": 0},
            },
            self.timeout,
        )
        try:
            parts = resp["candidates"][0]["content"]["parts"]
            text = "".join(p.get("text", "") for p in parts)
        except (KeyError, IndexError, TypeError):
            raise LLMError("unexpected response shape from Gemini") from None
        usage = resp.get("usageMetadata") or {}
        out = _int(usage.get("candidatesTokenCount"))
        thoughts = _int(usage.get("thoughtsTokenCount"))  # "thinking" tokens are billed as output
        if out is not None and thoughts:
            out += thoughts
        return LLMResult(text, _int(usage.get("promptTokenCount")), out)


class OllamaProvider(Provider):
    name = "ollama"
    needs_key = False
    default_base_url = "http://127.0.0.1:11434"

    def complete_usage(self, system: str, user: str, max_tokens: int = 1024) -> LLMResult:
        resp = self.transport(
            f"{self.base_url}/api/chat",
            {},
            {
                "model": self.model,
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
                "stream": False,
                "format": "json",
                "options": {"temperature": 0, "num_predict": max_tokens},
            },
            self.timeout,
        )
        try:
            text = resp["message"]["content"]
        except (KeyError, TypeError):
            raise LLMError("unexpected response shape from Ollama") from None
        return LLMResult(text, _int(resp.get("prompt_eval_count")), _int(resp.get("eval_count")))


PROVIDER_CLASSES = {
    cls.name: cls
    for cls in (AnthropicProvider, OpenAIProvider, OpenAICompatibleProvider, GeminiProvider, OllamaProvider)
}


def build_provider(llm_cfg, api_key: Optional[str], transport: Transport = post_json) -> Provider:
    cls = PROVIDER_CLASSES.get(llm_cfg.provider)
    if cls is None:
        raise LLMError(f"unknown provider {llm_cfg.provider!r}")
    if not llm_cfg.model:
        raise LLMError(f"llm.model is not set for provider {llm_cfg.provider!r}")
    return cls(model=llm_cfg.model, api_key=api_key, base_url=llm_cfg.base_url, timeout=llm_cfg.timeout,
               transport=transport)
