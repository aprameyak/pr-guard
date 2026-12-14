import json
import os
import urllib.error
import urllib.request
from typing import Any, Protocol

from prguard.judge.settings import JudgeSettings

MAX_REPLY_BYTES = 2_000_000


class JudgeError(RuntimeError):
    attempts: int = 1


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


class Provider(Protocol):
    def complete(self, system: str, user: str) -> str: ...


def post_json(url: str, headers: dict[str, str], body: dict[str, Any], timeout: int) -> Any:
    request = urllib.request.Request(
        url,
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    opener = urllib.request.build_opener(NoRedirect)
    try:
        with opener.open(request, timeout=timeout) as res:
            raw = res.read(MAX_REPLY_BYTES + 1)
    except urllib.error.HTTPError as exc:
        exc.close()
        raise JudgeError(f"the judge service answered with status {exc.code}") from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise JudgeError(f"the judge service could not be reached: {type(exc).__name__}") from None
    if len(raw) > MAX_REPLY_BYTES:
        raise JudgeError("the judge reply was too large")
    try:
        return json.loads(raw)
    except ValueError:
        raise JudgeError("the judge reply was not JSON") from None


def dig(data: Any, *path: Any) -> Any:
    for step in path:
        try:
            data = data[step]
        except (KeyError, IndexError, TypeError):
            raise JudgeError("the judge reply had an unexpected shape") from None
    return data


def text_of(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise JudgeError("the judge reply had no text")
    return value


class OpenAICompatible:
    def __init__(self, settings: JudgeSettings, key: str):
        self.settings = settings
        self.key = key

    def complete(self, system: str, user: str) -> str:
        base = self.settings.base_url
        url = f"{base}/chat/completions" if base.endswith("/v1") else f"{base}/v1/chat/completions"
        headers = {"Authorization": f"Bearer {self.key}"} if self.key else {}
        data = post_json(
            url,
            headers,
            {
                "model": self.settings.model,
                "temperature": 0,
                "max_tokens": self.settings.max_tokens,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
            },
            self.settings.timeout_seconds,
        )
        return text_of(dig(data, "choices", 0, "message", "content"))


class Anthropic:
    def __init__(self, settings: JudgeSettings, key: str):
        self.settings = settings
        self.key = key

    def complete(self, system: str, user: str) -> str:
        data = post_json(
            f"{self.settings.base_url}/v1/messages",
            {"x-api-key": self.key, "anthropic-version": "2023-06-01"},
            {
                "model": self.settings.model,
                "max_tokens": self.settings.max_tokens,
                "temperature": 0,
                "system": system,
                "messages": [{"role": "user", "content": user}],
            },
            self.settings.timeout_seconds,
        )
        blocks = dig(data, "content")
        for block in blocks if isinstance(blocks, list) else []:
            if isinstance(block, dict) and block.get("type") == "text":
                return text_of(block.get("text"))
        raise JudgeError("the judge reply had no text")


class Gemini:
    def __init__(self, settings: JudgeSettings, key: str):
        self.settings = settings
        self.key = key

    def complete(self, system: str, user: str) -> str:
        data = post_json(
            f"{self.settings.base_url}/v1beta/models/{self.settings.model}:generateContent",
            {"x-goog-api-key": self.key},
            {
                "systemInstruction": {"parts": [{"text": system}]},
                "contents": [{"role": "user", "parts": [{"text": user}]}],
                "generationConfig": {
                    "temperature": 0,
                    "maxOutputTokens": self.settings.max_tokens,
                },
            },
            self.settings.timeout_seconds,
        )
        return text_of(dig(data, "candidates", 0, "content", "parts", 0, "text"))


class Ollama:
    def __init__(self, settings: JudgeSettings, key: str):
        self.settings = settings

    def complete(self, system: str, user: str) -> str:
        data = post_json(
            f"{self.settings.base_url}/api/chat",
            {},
            {
                "model": self.settings.model,
                "stream": False,
                "options": {"temperature": 0, "num_predict": self.settings.max_tokens},
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
            },
            self.settings.timeout_seconds,
        )
        return text_of(dig(data, "message", "content"))


CLASSES = {
    "openai-compatible": OpenAICompatible,
    "anthropic": Anthropic,
    "gemini": Gemini,
    "ollama": Ollama,
}


def build_provider(settings: JudgeSettings, environ: dict[str, str] | None = None) -> Provider:
    env = os.environ if environ is None else environ
    key = env.get(settings.api_key_env, "") if settings.api_key_env else ""
    needs_key = settings.provider in ("anthropic", "gemini") or (
        settings.provider == "openai-compatible" and settings.base_url.startswith("https://")
    )
    if needs_key and not key:
        raise JudgeError(f"the judge key is missing: set {settings.api_key_env}")
    return CLASSES[settings.provider](settings, key)
