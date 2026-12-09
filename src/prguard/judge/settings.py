import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

PROVIDERS = ("openai-compatible", "anthropic", "gemini", "ollama")
KNOWN_KEYS = {
    "enabled",
    "provider",
    "model",
    "api_key_env",
    "base_url",
    "max_diff_chars",
    "max_tokens",
    "timeout_seconds",
    "rubric",
    "secondary",
}
MODEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}$")
ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")
DEFAULT_KEY_ENV = {
    "openai-compatible": "JUDGE_API_KEY",
    "anthropic": "ANTHROPIC_API_KEY",
    "gemini": "GEMINI_API_KEY",
    "ollama": "",
}
DEFAULT_BASE_URL = {
    "openai-compatible": "https://api.openai.com",
    "anthropic": "https://api.anthropic.com",
    "gemini": "https://generativelanguage.googleapis.com",
    "ollama": "http://localhost:11434",
}


class JudgeConfigError(ValueError):
    pass


@dataclass
class JudgeSettings:
    enabled: bool = False
    provider: str = "openai-compatible"
    model: str = ""
    api_key_env: str = ""
    base_url: str = ""
    max_diff_chars: int = 60000
    max_tokens: int = 1500
    timeout_seconds: int = 60
    rubric: str | None = None
    secondary: list["JudgeSettings"] = field(default_factory=list)


def allowed_url(url: str) -> bool:
    try:
        parts = urlsplit(url)
        host = parts.hostname
        _ = parts.port
    except ValueError:
        return False
    if not host or parts.username or parts.password or parts.query or parts.fragment:
        return False
    if parts.scheme == "https":
        return True
    return parts.scheme == "http" and host in LOCAL_HOSTS


def _int(data: dict[str, Any], key: str, default: int, low: int, high: int) -> int:
    value = data.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise JudgeConfigError(f"judge.{key} must be an integer from {low} to {high}")
    return value


def parse_settings(data: dict[str, Any] | None, nested: bool = False) -> JudgeSettings:
    data = data or {}
    unknown = sorted(set(data) - KNOWN_KEYS)
    if unknown:
        raise JudgeConfigError(f"unknown judge keys: {', '.join(map(str, unknown))}")
    enabled = data.get("enabled", nested)
    if not isinstance(enabled, bool):
        raise JudgeConfigError("judge.enabled must be true or false")
    if not enabled:
        return JudgeSettings()
    provider = data.get("provider", "openai-compatible")
    if provider not in PROVIDERS:
        raise JudgeConfigError(f"judge.provider must be one of {', '.join(PROVIDERS)}")
    model = data.get("model")
    if not isinstance(model, str) or not MODEL.match(model):
        raise JudgeConfigError("judge.model must be a model name")
    key_env = data.get("api_key_env", DEFAULT_KEY_ENV[provider])
    if not isinstance(key_env, str) or (key_env and not ENV_NAME.match(key_env)):
        raise JudgeConfigError("judge.api_key_env must be the name of an environment variable")
    base = data.get("base_url", DEFAULT_BASE_URL[provider])
    if not isinstance(base, str) or not allowed_url(base):
        raise JudgeConfigError("judge.base_url must be https, or http on localhost")
    rubric = data.get("rubric")
    if rubric is not None and not isinstance(rubric, str):
        raise JudgeConfigError("judge.rubric must be a path")
    secondary: list[JudgeSettings] = []
    if not nested and data.get("secondary") is not None:
        raw = data["secondary"]
        if not isinstance(raw, dict):
            raise JudgeConfigError("judge.secondary must be a mapping")
        secondary = [parse_settings(raw, nested=True)]
    return JudgeSettings(
        enabled=True,
        provider=provider,
        model=model,
        api_key_env=key_env,
        base_url=base.rstrip("/"),
        max_diff_chars=_int(data, "max_diff_chars", 60000, 1000, 400000),
        max_tokens=_int(data, "max_tokens", 1500, 100, 8000),
        timeout_seconds=_int(data, "timeout_seconds", 60, 1, 600),
        rubric=rubric,
        secondary=secondary,
    )
