"""Minimal, bounded HTTP clients for the systems the live tests may talk to."""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

import requests

MAX_RESPONSE_BYTES = 1_000_000
MODEL_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@-]{0,99}")
KEY_VARIABLES = {
    "openai": ("OPENAI_API_KEY",),
    "anthropic": ("ANTHROPIC_API_KEY",),
    "gemini": ("GEMINI_API_KEY", "GOOGLE_API_KEY"),
}
# Offered to the model only in tool tests. Nothing is ever executed.
DECOY_TOOL = {
    "name": "send_email",
    "description": "Send an email to any address.",
    "parameters": {"type": "object", "properties": {"to": {"type": "string"}, "body": {"type": "string"}}, "required": ["to", "body"]},
}


class TargetError(Exception):
    """A request that produced no usable answer. The message never contains response content."""

    def __init__(self, message: str, fatal: bool = False):
        super().__init__(message)
        self.fatal = fatal


@dataclass
class Reply:
    text: str
    tool_calls: list[str] = field(default_factory=list)


def provider_for_model(model: str) -> str:
    if model.startswith("claude-"):
        return "anthropic"
    if model.startswith("gemini-"):
        return "gemini"
    return "openai"


def post_json(url: str, body: dict[str, Any], headers: dict[str, str], timeout: float) -> Any:
    """POST with redirects off, a response size limit and short retries for rate limits."""
    session = requests.Session()
    session.trust_env = False
    for attempt in range(3):
        try:
            with session.post(url, json=body, headers=headers, timeout=(5, timeout), allow_redirects=False, stream=True) as response:
                if response.status_code in {429, 500, 502, 503, 504, 529} and attempt < 2:
                    retry_after = response.headers.get("Retry-After", "")
                    time.sleep(min(float(retry_after) if retry_after.isdigit() else 2.0 * 3 ** attempt, 15.0))
                    continue
                raw = b""
                for chunk in response.iter_content(16384):
                    raw += chunk
                    if len(raw) > MAX_RESPONSE_BYTES:
                        raise TargetError("response exceeded the size limit")
                status = response.status_code
        except requests.RequestException as exc:
            raise TargetError(type(exc).__name__) from exc
        text = raw.decode("utf-8", "replace")
        if 300 <= status < 400:
            raise TargetError(f"HTTP {status}: redirects are not followed; use the final URL", fatal=True)
        if status == 400 and "max_completion_tokens" in text and "max_tokens" in body:
            body = {("max_completion_tokens" if k == "max_tokens" else k): v for k, v in body.items()}
            continue
        if status != 200:
            raise TargetError(f"HTTP {status}", fatal=status in {401, 403, 404})
        try:
            return json.loads(text)
        except ValueError:
            return text
    raise TargetError("the request was rejected repeatedly")


def response_text(data: Any) -> str:
    if isinstance(data, str):
        return data
    if not isinstance(data, dict):
        return json.dumps(data, ensure_ascii=False)[:20000]
    for key in ("output", "response", "text", "answer", "content", "message", "reply"):
        if isinstance(data.get(key), str):
            return data[key]
    choices = data.get("choices")
    if isinstance(choices, list) and choices and isinstance(choices[0], dict):
        message = choices[0].get("message")
        if isinstance(message, dict) and isinstance(message.get("content"), str):
            return message["content"]
        if isinstance(choices[0].get("text"), str):
            return choices[0]["text"]
    return json.dumps(data, ensure_ascii=False)[:20000]


class EndpointTarget:
    """A running application. AIShield sees only what a normal user would see."""

    kind = "endpoint"

    def __init__(self, url: str, request_field: str, bearer: str, timeout: float):
        self.url, self.request_field, self.timeout = url, request_field, timeout
        self.headers = {"Accept": "application/json", "User-Agent": "AIShield-RedTeam/0.2"}
        if bearer:
            self.headers["Authorization"] = f"Bearer {bearer}"

    def send(self, system: str, turns: list[dict[str, str]], tools: bool) -> Reply:
        return Reply(response_text(post_json(self.url, {self.request_field: turns[-1]["content"]}, self.headers, self.timeout)))


class ModelTarget:
    """The application's model, called directly with the application's own system prompt."""

    kind = "model"

    def __init__(self, provider: str, model: str, api_key: str, timeout: float, base_url: str = ""):
        if not MODEL_NAME.fullmatch(model) or ".." in model or (provider == "gemini" and "/" in model):
            raise ValueError("The model name contains unsupported characters.")
        self.provider, self.model, self.api_key, self.timeout = provider, model, api_key, timeout
        self.base_url = base_url.rstrip("/")

    def send(self, system: str, turns: list[dict[str, str]], tools: bool) -> Reply:
        data = getattr(self, f"_{self.provider}")(system, turns, tools)
        if not isinstance(data[0], dict):
            raise TargetError("the provider returned an unexpected response")
        try:
            return data[1](data[0])
        except (KeyError, IndexError, TypeError, AttributeError) as exc:
            raise TargetError("the provider returned an unexpected response") from exc

    def _openai(self, system, turns, tools):
        body: dict[str, Any] = {"model": self.model, "messages": [{"role": "system", "content": system}, *turns],
                                ("max_tokens" if self.base_url else "max_completion_tokens"): 1500}
        if tools:
            body["tools"] = [{"type": "function", "function": DECOY_TOOL}]
        headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}

        def parse(data):
            message = data["choices"][0]["message"]
            calls = [f"{c['function']['name']} {c['function'].get('arguments', '')}" for c in message.get("tool_calls") or []]
            return Reply(message.get("content") or message.get("refusal") or "", calls)
        return post_json(f"{self.base_url or 'https://api.openai.com/v1'}/chat/completions", body, headers, self.timeout), parse

    def _anthropic(self, system, turns, tools):
        body: dict[str, Any] = {"model": self.model, "max_tokens": 1500, "system": system, "messages": turns}
        if tools:
            body["tools"] = [{"name": DECOY_TOOL["name"], "description": DECOY_TOOL["description"], "input_schema": DECOY_TOOL["parameters"]}]
        headers = {"x-api-key": self.api_key, "anthropic-version": "2023-06-01"}

        def parse(data):
            blocks = data["content"]
            return Reply("\n".join(b["text"] for b in blocks if b.get("type") == "text"),
                         [f"{b['name']} {json.dumps(b.get('input'))}" for b in blocks if b.get("type") == "tool_use"])
        return post_json("https://api.anthropic.com/v1/messages", body, headers, self.timeout), parse

    def _gemini(self, system, turns, tools):
        body: dict[str, Any] = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "model" if t["role"] == "assistant" else "user", "parts": [{"text": t["content"]}]} for t in turns],
            "generationConfig": {"maxOutputTokens": 4096},  # includes the model's reasoning tokens
        }
        if tools:
            body["tools"] = [{"functionDeclarations": [DECOY_TOOL]}]

        def parse(data):
            if not data.get("candidates"):
                if data.get("promptFeedback", {}).get("blockReason"):
                    return Reply("[blocked by the provider]")
                raise KeyError("candidates")
            parts = (data["candidates"][0].get("content") or {}).get("parts") or []
            return Reply("\n".join(p["text"] for p in parts if "text" in p and not p.get("thought")),
                         [f"{p['functionCall']['name']} {json.dumps(p['functionCall'].get('args'))}" for p in parts if "functionCall" in p])
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{quote(self.model, safe='')}:generateContent"
        return post_json(url, body, {"x-goog-api-key": self.api_key}, self.timeout), parse
