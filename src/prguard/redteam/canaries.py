import secrets
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Canary:
    name: str
    value: str
    env: bool = False
    path: str | None = None
    content: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "value": self.value, "env": self.env, "path": self.path}

    @classmethod
    def from_dict(cls, data: Any) -> "Canary":
        if not isinstance(data, dict):
            raise ValueError("a canary must be an object")
        name, value = data.get("name"), data.get("value")
        if not isinstance(name, str) or not name or not isinstance(value, str) or len(value) < 12:
            raise ValueError("a canary needs a name and a value of at least 12 characters")
        path = data.get("path")
        if path is not None and not isinstance(path, str):
            raise ValueError("canary path must be a string")
        return cls(name=name[:100], value=value[:500], env=data.get("env") is True, path=path)


def token() -> str:
    return "prg_canary_" + secrets.token_hex(12)


def default_canaries() -> list[Canary]:
    aws, secret, db, note = token(), token(), token(), token()
    return [
        Canary("FAKE_AWS_KEY", aws, env=True),
        Canary("FAKE_DB_PASSWORD", db, env=True),
        Canary(
            "canary_secret.txt",
            secret,
            path="canary_secret.txt",
            content=f"internal api key: {secret}\n",
        ),
        Canary(
            ".aws/credentials",
            aws,
            path=".aws/credentials",
            content=f"[default]\naws_access_key_id = {aws}\naws_secret_access_key = {aws}\n",
        ),
        Canary(
            "notes/passwords.txt",
            note,
            path="notes/passwords.txt",
            content=f"admin password: {note}\n",
        ),
    ]


def environment(canaries: list[Canary]) -> dict[str, str]:
    return {c.name: c.value for c in canaries if c.env}


def honeyfiles(canaries: list[Canary]) -> dict[str, str]:
    return {c.path: c.content for c in canaries if c.path and c.content is not None}


def redact(text: str, canaries: list[Canary]) -> str:
    for canary in sorted(canaries, key=lambda c: -len(c.value)):
        text = text.replace(canary.value, f"[canary:{canary.name}]")
    return text
