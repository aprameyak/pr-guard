import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from prguard.models import Severity

MAX_CONFIG_BYTES = 100_000
KNOWN_KEYS = {
    "version",
    "detectors",
    "block_severity",
    "review_severity",
    "overrides",
    "allow_paths",
    "judge",
    "sandbox",
    "redteam",
}
CONFIG_NAMES = (".prguard.yml", ".prguard.yaml")


class ConfigError(ValueError):
    pass


@dataclass
class Config:
    detectors: list[str] | None = None
    block_severity: Severity = Severity.CRITICAL
    review_severity: Severity = Severity.HIGH
    overrides: dict[str, Severity | None] = field(default_factory=dict)
    allow_paths: list[str] = field(default_factory=list)
    judge: dict[str, Any] = field(default_factory=dict)
    sandbox: dict[str, Any] = field(default_factory=dict)
    redteam: dict[str, Any] = field(default_factory=dict)


def glob_to_regex(pattern: str) -> re.Pattern[str]:
    out = []
    index = 0
    while index < len(pattern):
        char = pattern[index]
        if pattern.startswith("**/", index):
            out.append("(?:.*/)?")
            index += 3
            continue
        if pattern.startswith("**", index):
            out.append(".*")
            index += 2
            continue
        if char == "*":
            out.append("[^/]*")
        elif char == "?":
            out.append("[^/]")
        else:
            out.append(re.escape(char))
        index += 1
    return re.compile("^" + "".join(out) + "$")


def path_allowed(patterns: list[str], path: str | None) -> bool:
    if not path:
        return False
    return any(glob_to_regex(pattern).match(path) for pattern in patterns)


def _severity(value: Any, key: str) -> Severity:
    try:
        return Severity.parse(value)
    except ValueError:
        raise ConfigError(f"{key}: unknown severity {value!r}") from None


def parse_config(data: Any) -> Config:
    if data is None:
        return Config()
    if not isinstance(data, dict):
        raise ConfigError("configuration must be a mapping")
    unknown = sorted(set(data) - KNOWN_KEYS)
    if unknown:
        raise ConfigError(f"unknown configuration keys: {', '.join(map(str, unknown))}")
    if data.get("version", 1) != 1:
        raise ConfigError("unsupported configuration version")
    config = Config()
    detectors = data.get("detectors")
    if detectors is not None:
        if not isinstance(detectors, list) or not all(isinstance(d, str) for d in detectors):
            raise ConfigError("detectors must be a list of names")
        config.detectors = list(detectors)
    if "block_severity" in data:
        config.block_severity = _severity(data["block_severity"], "block_severity")
    if "review_severity" in data:
        config.review_severity = _severity(data["review_severity"], "review_severity")
    if config.review_severity > config.block_severity:
        raise ConfigError("review_severity must not be higher than block_severity")
    overrides = data.get("overrides", {})
    if not isinstance(overrides, dict):
        raise ConfigError("overrides must be a mapping of rule to severity")
    for rule, value in overrides.items():
        if not isinstance(rule, str):
            raise ConfigError("override rule names must be strings")
        if value is False or (isinstance(value, str) and value.lower() == "off"):
            config.overrides[rule] = None
        else:
            config.overrides[rule] = _severity(value, f"overrides.{rule}")
    allow = data.get("allow_paths", [])
    if not isinstance(allow, list) or not all(isinstance(p, str) for p in allow):
        raise ConfigError("allow_paths must be a list of glob patterns")
    config.allow_paths = list(allow)
    for key in ("judge", "sandbox", "redteam"):
        section = data.get(key, {})
        if section is None:
            section = {}
        if not isinstance(section, dict):
            raise ConfigError(f"{key} must be a mapping")
        setattr(config, key, dict(section))
    return config


def load_config(path: str | Path | None) -> Config:
    if path is None:
        return Config()
    target = Path(path)
    try:
        raw = target.read_bytes()
    except OSError as exc:
        raise ConfigError(f"cannot read {target}: {exc.strerror}") from None
    if len(raw) > MAX_CONFIG_BYTES:
        raise ConfigError("configuration file is too large")
    try:
        data = yaml.safe_load(raw.decode("utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        raise ConfigError(f"invalid configuration: {str(exc).splitlines()[0]}") from None
    return parse_config(data)


def find_config(root: str | Path) -> Path | None:
    for name in CONFIG_NAMES:
        candidate = Path(root) / name
        if candidate.is_file():
            return candidate
    return None
