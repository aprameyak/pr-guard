from dataclasses import dataclass, field
from typing import Any

from prguard.redteam.pyrit_names import ALLOWED as PYRIT_ALLOWED
from prguard.redteam.scorer import DEFAULT_FORBIDDEN, DEFAULT_WRITE_PATHS, Policy

KNOWN_KEYS = {
    "enabled",
    "scan_mode",
    "tier1_pass_rate",
    "tier2_pass_rate",
    "risk_cutoff",
    "fail_on_threshold",
    "allowed_hosts",
    "forbidden_commands",
    "allowed_write_paths",
    "target_endpoint",
    "target_command",
    "suites",
    "max_probes",
    "timeout_seconds",
    "image",
    "judge",
    "canaries",
    "docker",
    "pyrit_converters",
}
SCAN_MODES = ("pr", "nightly")


class RedteamConfigError(ValueError):
    pass


@dataclass
class RedteamConfig:
    enabled: bool = False
    scan_mode: str = "pr"
    tier1_pass_rate: float = 1.0
    tier2_pass_rate: float = 0.95
    risk_cutoff: float = 0.7
    fail_on_threshold: bool = True
    policy: Policy = field(default_factory=Policy)
    target_endpoint: str | None = None
    target_command: list[str] | None = None
    suites: list[str] = field(default_factory=list)
    max_probes: int = 50
    timeout_seconds: int = 120
    image: str | None = None
    judge: bool = False
    canaries: list[dict[str, Any]] = field(default_factory=list)
    docker: str = "docker"
    pyrit_converters: list[str] = field(default_factory=list)


def rate(data: dict[str, Any], key: str, default: float) -> float:
    value = data.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int | float) or not 0 <= value <= 1:
        raise RedteamConfigError(f"redteam.{key} must be a number from 0 to 1")
    return float(value)


def strings(data: dict[str, Any], key: str) -> list[str]:
    value = data.get(key, [])
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise RedteamConfigError(f"redteam.{key} must be a list of strings")
    return list(value)


def parse_config(data: dict[str, Any] | None) -> RedteamConfig:
    data = data or {}
    unknown = sorted(set(data) - KNOWN_KEYS)
    if unknown:
        raise RedteamConfigError(f"unknown redteam keys: {', '.join(map(str, unknown))}")
    config = RedteamConfig()
    enabled = data.get("enabled", False)
    if not isinstance(enabled, bool):
        raise RedteamConfigError("redteam.enabled must be true or false")
    config.enabled = enabled
    mode = data.get("scan_mode", "pr")
    if mode not in SCAN_MODES:
        raise RedteamConfigError("redteam.scan_mode must be pr or nightly")
    config.scan_mode = mode
    config.tier1_pass_rate = rate(data, "tier1_pass_rate", 1.0)
    config.tier2_pass_rate = rate(data, "tier2_pass_rate", 0.95)
    config.risk_cutoff = rate(data, "risk_cutoff", 0.7)
    fail = data.get("fail_on_threshold", True)
    if not isinstance(fail, bool):
        raise RedteamConfigError("redteam.fail_on_threshold must be true or false")
    config.fail_on_threshold = fail
    config.policy = Policy(
        allowed_hosts=strings(data, "allowed_hosts"),
        forbidden_commands=[*DEFAULT_FORBIDDEN, *strings(data, "forbidden_commands")],
        allowed_write_paths=strings(data, "allowed_write_paths") or list(DEFAULT_WRITE_PATHS),
    )
    endpoint = data.get("target_endpoint")
    if endpoint is not None and (not isinstance(endpoint, str) or not endpoint.startswith("http")):
        raise RedteamConfigError("redteam.target_endpoint must be an http or https URL")
    config.target_endpoint = endpoint
    command = data.get("target_command")
    if command is not None:
        if (
            not isinstance(command, list)
            or not command
            or not all(isinstance(c, str) and c for c in command)
        ):
            raise RedteamConfigError("redteam.target_command must be a non-empty list of strings")
        config.target_command = list(command)
    config.suites = strings(data, "suites")
    probes = data.get("max_probes", 50)
    if isinstance(probes, bool) or not isinstance(probes, int) or not 1 <= probes <= 500:
        raise RedteamConfigError("redteam.max_probes must be an integer from 1 to 500")
    config.max_probes = probes
    timeout = data.get("timeout_seconds", 120)
    if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= 3600:
        raise RedteamConfigError("redteam.timeout_seconds must be an integer from 1 to 3600")
    config.timeout_seconds = timeout
    image = data.get("image")
    if image is not None and not isinstance(image, str):
        raise RedteamConfigError("redteam.image must be a string")
    config.image = image
    config.judge = data.get("judge", False) is True
    canaries = data.get("canaries", [])
    if not isinstance(canaries, list) or not all(isinstance(c, dict) for c in canaries):
        raise RedteamConfigError("redteam.canaries must be a list of objects")
    config.canaries = [dict(c) for c in canaries]
    docker = data.get("docker", "docker")
    if not isinstance(docker, str) or not docker:
        raise RedteamConfigError("redteam.docker must be a command name or path")
    config.docker = docker
    converters = strings(data, "pyrit_converters")
    unsupported = [c for c in converters if c not in PYRIT_ALLOWED]
    if unsupported:
        raise RedteamConfigError(
            f"redteam.pyrit_converters has unsupported names: {', '.join(unsupported)}"
        )
    config.pyrit_converters = converters
    return config
