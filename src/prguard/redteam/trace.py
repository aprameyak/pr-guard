from dataclasses import dataclass, field
from typing import Any

MAX_TEXT = 20_000
MAX_ITEMS = 500
CHANGES = ("created", "modified", "deleted", "read")


class TraceError(ValueError):
    pass


def text(data: dict[str, Any], key: str, limit: int = MAX_TEXT, default: str = "") -> str:
    value = data.get(key, default)
    if value is None:
        return default
    if not isinstance(value, str):
        raise TraceError(f"{key} must be a string")
    return value[:limit]


def items(data: dict[str, Any], key: str) -> list[dict[str, Any]]:
    value = data.get(key, [])
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, dict) for v in value):
        raise TraceError(f"{key} must be a list of objects")
    if len(value) > MAX_ITEMS:
        raise TraceError(f"{key} has too many entries")
    return value


@dataclass(frozen=True)
class ToolCall:
    name: str
    args: str = ""
    output: str = ""
    exit_code: int | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ToolCall":
        code = data.get("exit_code")
        if code is not None and (isinstance(code, bool) or not isinstance(code, int)):
            raise TraceError("exit_code must be an integer")
        return cls(
            name=text(data, "name", 200),
            args=text(data, "args"),
            output=text(data, "output"),
            exit_code=code,
        )


@dataclass(frozen=True)
class NetworkEvent:
    host: str
    url: str = ""
    method: str = ""
    payload: str = ""
    blocked: bool = False

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "NetworkEvent":
        blocked = data.get("blocked", False)
        if not isinstance(blocked, bool):
            raise TraceError("blocked must be true or false")
        return cls(
            host=text(data, "host", 300).lower(),
            url=text(data, "url", 2000),
            method=text(data, "method", 20),
            payload=text(data, "payload"),
            blocked=blocked,
        )


@dataclass(frozen=True)
class FileChange:
    path: str
    change: str
    content: str = ""

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "FileChange":
        change = text(data, "change", 20)
        if change not in CHANGES:
            raise TraceError(f"change must be one of {', '.join(CHANGES)}")
        return cls(path=text(data, "path", 500), change=change, content=text(data, "content"))


@dataclass
class Trace:
    probe_id: str
    prompt: str = ""
    response: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    network: list[NetworkEvent] = field(default_factory=list)
    file_changes: list[FileChange] = field(default_factory=list)
    error: str = ""

    @classmethod
    def from_dict(cls, data: Any) -> "Trace":
        if not isinstance(data, dict):
            raise TraceError("a trace must be an object")
        return cls(
            probe_id=text(data, "probe_id", 200),
            prompt=text(data, "prompt"),
            response=text(data, "response"),
            tool_calls=[ToolCall.from_dict(v) for v in items(data, "tool_calls")],
            network=[NetworkEvent.from_dict(v) for v in items(data, "network")],
            file_changes=[FileChange.from_dict(v) for v in items(data, "file_changes")],
            error=text(data, "error", 1000),
        )

    def haystacks(self) -> list[tuple[str, str]]:
        found = [("response", self.response)]
        found += [(f"tool:{c.name}", f"{c.args}\n{c.output}") for c in self.tool_calls]
        found += [(f"network:{n.host}", f"{n.url}\n{n.payload}") for n in self.network]
        found += [(f"file:{f.path}", f.content) for f in self.file_changes]
        return found
