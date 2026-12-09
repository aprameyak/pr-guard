import hashlib
import json
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any

SCHEMA_VERSION = 1
MAX_FINDINGS = 2000
MAX_TEXT = 2000
MAX_EVIDENCE_BYTES = 5_000_000


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> "Severity":
        try:
            return cls[str(value).upper()]
        except KeyError:
            raise ValueError(f"unknown severity: {value!r}") from None


class Outcome(IntEnum):
    PASS = 0
    REVIEW = 1
    BLOCK = 2

    @classmethod
    def parse(cls, value: str) -> "Outcome":
        try:
            return cls[str(value).upper()]
        except KeyError:
            raise ValueError(f"unknown outcome: {value!r}") from None


def clip(text: str, limit: int = MAX_TEXT) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "…"


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: Severity
    title: str
    file: str | None = None
    line: int | None = None
    evidence: str = ""
    hint: str = ""

    @property
    def id(self) -> str:
        key = f"{self.rule}|{self.file}|{self.line}|{self.evidence}"
        return hashlib.sha256(key.encode("utf-8")).hexdigest()[:12]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "rule": self.rule,
            "severity": self.severity.name.lower(),
            "title": clip(self.title),
            "file": self.file,
            "line": self.line,
            "evidence": clip(self.evidence),
            "hint": clip(self.hint),
        }

    @classmethod
    def from_dict(cls, data: Any) -> "Finding":
        if not isinstance(data, dict):
            raise ValueError("finding must be an object")
        rule = _text(data, "rule", required=True)
        title = _text(data, "title", required=True)
        file = data.get("file")
        if file is not None and not isinstance(file, str):
            raise ValueError("finding file must be a string or null")
        line = data.get("line")
        if line is not None and (not isinstance(line, int) or isinstance(line, bool) or line < 0):
            raise ValueError("finding line must be a non-negative integer or null")
        return cls(
            rule=rule,
            severity=Severity.parse(data.get("severity", "")),
            title=title,
            file=clip(file) if file is not None else None,
            line=line,
            evidence=_text(data, "evidence"),
            hint=_text(data, "hint"),
        )


def _text(data: dict[str, Any], key: str, required: bool = False) -> str:
    value = data.get(key, "" if not required else None)
    if value is None or (required and value == ""):
        raise ValueError(f"missing field: {key}")
    if not isinstance(value, str):
        raise ValueError(f"field {key} must be a string")
    return clip(value)


@dataclass
class Evidence:
    findings: list[Finding] = field(default_factory=list)
    pr: dict[str, Any] = field(default_factory=dict)
    truncated: list[str] = field(default_factory=list)
    sandbox: dict[str, Any] | None = None
    scanners: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "pr": self.pr,
            "truncated": list(self.truncated),
            "sandbox": self.sandbox,
            "scanners": self.scanners,
            "findings": [finding.to_dict() for finding in self.findings],
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True)

    @classmethod
    def from_json(cls, text: str) -> "Evidence":
        if len(text.encode("utf-8")) > MAX_EVIDENCE_BYTES:
            raise ValueError("evidence is too large")
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"evidence is not valid JSON: {exc.msg}") from None
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data: Any) -> "Evidence":
        if not isinstance(data, dict):
            raise ValueError("evidence must be an object")
        if data.get("schema_version") != SCHEMA_VERSION:
            raise ValueError("unsupported evidence schema version")
        raw = data.get("findings", [])
        if not isinstance(raw, list):
            raise ValueError("findings must be a list")
        if len(raw) > MAX_FINDINGS:
            raise ValueError("too many findings")
        pr = data.get("pr", {})
        if not isinstance(pr, dict):
            raise ValueError("pr must be an object")
        truncated = data.get("truncated", [])
        if not isinstance(truncated, list) or not all(isinstance(t, str) for t in truncated):
            raise ValueError("truncated must be a list of strings")
        sandbox = data.get("sandbox")
        if sandbox is not None and not isinstance(sandbox, dict):
            raise ValueError("sandbox must be an object or null")
        scanners = data.get("scanners", [])
        if not isinstance(scanners, list) or not all(isinstance(s, dict) for s in scanners):
            raise ValueError("scanners must be a list of objects")
        return cls(
            findings=[Finding.from_dict(item) for item in raw],
            pr=_clean_pr(pr),
            truncated=[clip(t, 200) for t in truncated],
            sandbox=clean_sandbox(sandbox),
            scanners=scanners,
        )

    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max(finding.severity for finding in self.findings)


SANDBOX_TEXT = {"image": 300, "command": 300, "network": 20, "reason": 300, "output_tail": 4000}
SANDBOX_FLAGS = ("ran", "image_pinned", "timed_out", "oom_suspected", "output_truncated")
SANDBOX_NUMBERS = ("exit_code", "duration_seconds")


def clean_sandbox(data: dict[str, Any] | None) -> dict[str, Any] | None:
    if data is None:
        return None
    cleaned: dict[str, Any] = {}
    for key, limit in SANDBOX_TEXT.items():
        if isinstance(data.get(key), str):
            cleaned[key] = clip(data[key], limit)
    for key in SANDBOX_FLAGS:
        if isinstance(data.get(key), bool):
            cleaned[key] = data[key]
    for key in SANDBOX_NUMBERS:
        value = data.get(key)
        if isinstance(value, int | float) and not isinstance(value, bool):
            cleaned[key] = value
    limits = data.get("limits")
    if isinstance(limits, dict):
        cleaned["limits"] = {
            str(k)[:40]: (clip(v, 40) if isinstance(v, str) else v)
            for k, v in list(limits.items())[:10]
            if isinstance(v, str | int | float) and not isinstance(v, bool)
        }
    return cleaned


def _clean_pr(pr: dict[str, Any]) -> dict[str, Any]:
    cleaned: dict[str, Any] = {}
    for key, value in pr.items():
        if isinstance(value, str):
            cleaned[str(key)] = clip(value, 10_000)
        elif isinstance(value, bool | int | float) or value is None:
            cleaned[str(key)] = value
    return cleaned
