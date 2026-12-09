import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from prguard.detectors.secrets import PATTERNS, redact
from prguard.models import Evidence, Finding, Severity, clip

KNOWN_KEYS = {
    "enabled",
    "image",
    "command",
    "timeout_seconds",
    "memory",
    "cpus",
    "pids",
    "runtime",
    "max_repo_mb",
    "docker",
}
IMAGE = re.compile(
    r"^[a-z0-9][a-z0-9._/-]{0,200}"
    r"(?::[A-Za-z0-9_][A-Za-z0-9._-]{0,127})?"
    r"(?:@sha256:[0-9a-f]{64})?$"
)
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
MEMORY = re.compile(r"^[1-9][0-9]{0,5}[mg]$")
RUNTIME = re.compile(r"^[a-z][a-z0-9-]{0,30}$")
DOCKER_BINARY = re.compile(r"^[A-Za-z0-9_./-]{1,200}$")
MAX_TIMEOUT = 3600
MAX_CPUS = 4.0
MAX_PIDS = 1024
MAX_REPO_MB = 500
MAX_OUTPUT_BYTES = 20_000_000
TAIL_BYTES = 65_536
EVIDENCE_TAIL = 4000
NETWORK_ATTEMPT = re.compile(
    r"Network is unreachable|Temporary failure in name resolution|Name or service not known|"
    r"Could not resolve host|getaddrinfo (?:ENOTFOUND|EAI_AGAIN)|ENETUNREACH|"
    r"Failed to establish a new connection|Max retries exceeded with url",
    re.IGNORECASE,
)


class SandboxError(ValueError):
    pass


@dataclass(frozen=True)
class SandboxConfig:
    enabled: bool = False
    image: str = ""
    command: tuple[str, ...] = ()
    shell: bool = False
    timeout_seconds: int = 600
    memory: str = "1g"
    cpus: float = 2.0
    pids: int = 256
    runtime: str | None = None
    max_repo_mb: int = MAX_REPO_MB
    docker: str = "docker"

    @property
    def pinned(self) -> bool:
        return bool(DIGEST.search(self.image))


def _int(value: Any, key: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise SandboxError(f"sandbox.{key} must be an integer from {low} to {high}")
    return value


def parse_config(data: dict[str, Any] | None) -> SandboxConfig:
    data = data or {}
    unknown = sorted(set(data) - KNOWN_KEYS)
    if unknown:
        raise SandboxError(f"unknown sandbox keys: {', '.join(map(str, unknown))}")
    enabled = data.get("enabled", False)
    if not isinstance(enabled, bool):
        raise SandboxError("sandbox.enabled must be true or false")
    if not enabled:
        return SandboxConfig()
    image = data.get("image")
    if not isinstance(image, str) or not IMAGE.match(image):
        raise SandboxError("sandbox.image must be an image name, ideally pinned by digest")
    raw = data.get("command")
    shell = False
    if isinstance(raw, str) and raw.strip():
        command: tuple[str, ...] = ("sh", "-c", raw)
        shell = True
    elif isinstance(raw, list) and raw and all(isinstance(a, str) and a for a in raw):
        command = tuple(raw)
    else:
        raise SandboxError("sandbox.command must be a string or a non-empty list of strings")
    memory = data.get("memory", "1g")
    if not isinstance(memory, str) or not MEMORY.match(memory):
        raise SandboxError("sandbox.memory must look like 512m or 2g")
    cpus = data.get("cpus", 2)
    if isinstance(cpus, bool) or not isinstance(cpus, int | float) or not 0.1 <= cpus <= MAX_CPUS:
        raise SandboxError(f"sandbox.cpus must be between 0.1 and {MAX_CPUS:g}")
    runtime = data.get("runtime")
    if runtime is not None and (not isinstance(runtime, str) or not RUNTIME.match(runtime)):
        raise SandboxError("sandbox.runtime must be a runtime name such as runsc")
    docker = data.get("docker", "docker")
    if not isinstance(docker, str) or not DOCKER_BINARY.match(docker):
        raise SandboxError("sandbox.docker must be a path or command name")
    return SandboxConfig(
        enabled=True,
        image=image,
        command=command,
        shell=shell,
        timeout_seconds=_int(data.get("timeout_seconds", 600), "timeout_seconds", 1, MAX_TIMEOUT),
        memory=memory,
        cpus=float(cpus),
        pids=_int(data.get("pids", 256), "pids", 16, MAX_PIDS),
        runtime=runtime,
        max_repo_mb=_int(data.get("max_repo_mb", MAX_REPO_MB), "max_repo_mb", 1, MAX_REPO_MB),
        docker=docker,
    )


def container_name() -> str:
    return f"prguard-{uuid.uuid4().hex[:16]}"


ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")


def build_command(
    config: SandboxConfig,
    name: str,
    workspace: str,
    env: dict[str, str] | None = None,
    interactive: bool = False,
) -> list[str]:
    extra = []
    for key, value in (env or {}).items():
        if not ENV_NAME.match(key) or "\n" in value or "\x00" in value:
            raise SandboxError("invalid environment variable for the container")
        extra += ["--env", f"{key}={value}"]
    args = [
        config.docker,
        "run",
        *(["--interactive"] if interactive else []),
        "--rm",
        "--init",
        "--name",
        name,
        "--label",
        "prguard=sandbox",
        "--network",
        "none",
        "--read-only",
        "--tmpfs",
        "/tmp:rw,nosuid,nodev,size=256m",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--pids-limit",
        str(config.pids),
        "--memory",
        config.memory,
        "--memory-swap",
        config.memory,
        "--cpus",
        f"{config.cpus:g}",
        "--ulimit",
        "nofile=1024:1024",
        "--user",
        "65534:65534",
        "--env",
        "HOME=/tmp",
        "--env",
        "CI=true",
        *extra,
        "--mount",
        f"type=bind,source={workspace},target=/workspace",
        "--workdir",
        "/workspace",
    ]
    if config.runtime:
        args += ["--runtime", config.runtime]
    args += [config.image, *config.command]
    return args


def redact_text(text: str) -> tuple[str, list[tuple[str, Severity]]]:
    hits: list[tuple[str, Severity]] = []
    for pattern in PATTERNS:
        for match in pattern.regex.finditer(text):
            hits.append((pattern.rule, pattern.severity))
            text = text.replace(match.group(0), redact(match.group(0)))
    return text, hits


def prepare_workspace(repo: Path, limit_mb: int) -> Path:
    root = Path(tempfile.mkdtemp(prefix="prguard-ws-"))
    target = root / "workspace"
    if "," in str(target):
        shutil.rmtree(root, ignore_errors=True)
        raise SandboxError("the temporary directory path must not contain a comma")
    total = 0
    for path in repo.rglob("*"):
        if ".git" in path.relative_to(repo).parts:
            continue
        if path.is_file() and not path.is_symlink():
            total += path.stat().st_size
            if total > limit_mb * 1024 * 1024:
                shutil.rmtree(root, ignore_errors=True)
                raise SandboxError(f"the repository is larger than {limit_mb} MB")
    shutil.copytree(repo, target, symlinks=True, ignore=shutil.ignore_patterns(".git"))
    for current, _dirs, files in os.walk(target):
        os.chmod(current, 0o777)
        for item in files:
            path = os.path.join(current, item)
            if not os.path.islink(path):
                os.chmod(path, os.stat(path).st_mode | 0o666)
    return target


class Capture:
    def __init__(self, stream):
        self.stream = stream
        self.tail = bytearray()
        self.total = 0
        self.overflow = False
        self.thread = threading.Thread(target=self.read, daemon=True)

    def read(self) -> None:
        while True:
            chunk = self.stream.read(65_536)
            if not chunk:
                return
            self.total += len(chunk)
            self.tail += chunk
            if len(self.tail) > TAIL_BYTES:
                del self.tail[: len(self.tail) - TAIL_BYTES]
            if self.total > MAX_OUTPUT_BYTES:
                self.overflow = True


def run_container(
    config: SandboxConfig,
    workspace: Path,
    env: dict[str, str] | None = None,
    stdin_text: str | None = None,
) -> dict[str, Any]:
    name = container_name()
    command = build_command(config, name, str(workspace), env, stdin_text is not None)
    started = time.monotonic()
    try:
        proc = subprocess.Popen(
            command,
            stdin=subprocess.PIPE if stdin_text is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env={"PATH": os.environ.get("PATH", ""), "HOME": os.environ.get("HOME", "")},
        )
    except OSError as exc:
        return {"ran": False, "reason": f"could not start docker: {exc.strerror}"}
    capture = Capture(proc.stdout)
    capture.thread.start()
    if stdin_text is not None and proc.stdin is not None:
        try:
            proc.stdin.write(stdin_text.encode("utf-8"))
            proc.stdin.close()
        except OSError:
            pass
    timed_out = False
    deadline = started + config.timeout_seconds
    while proc.poll() is None:
        if time.monotonic() > deadline or capture.overflow:
            timed_out = time.monotonic() > deadline
            subprocess.run(
                [config.docker, "kill", name],
                capture_output=True,
                check=False,
                timeout=30,
            )
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            break
        time.sleep(0.05)
    capture.thread.join(timeout=5)
    proc.stdout.close()
    duration = round(time.monotonic() - started, 2)
    exit_code = proc.returncode
    text = capture.tail.decode("utf-8", errors="replace")
    return {
        "ran": True,
        "exit_code": exit_code,
        "duration_seconds": duration,
        "timed_out": timed_out,
        "output_overflow": capture.overflow,
        "output": text,
    }


def summarize(config: SandboxConfig, raw: dict[str, Any]) -> tuple[dict[str, Any], list[Finding]]:
    base = {
        "image": clip(config.image, 300),
        "image_pinned": config.pinned,
        "command": clip(" ".join(config.command[2:] if config.shell else config.command), 300),
        "network": "none",
        "limits": {
            "timeout_seconds": config.timeout_seconds,
            "memory": config.memory,
            "cpus": config.cpus,
            "pids": config.pids,
            "runtime": config.runtime or "default",
        },
    }
    if not raw.get("ran"):
        return {**base, "ran": False, "reason": clip(str(raw.get("reason", "unknown")), 300)}, [
            Finding(
                rule="sandbox.unavailable",
                severity=Severity.INFO,
                title="The sandbox could not run",
                evidence=clip(str(raw.get("reason", "")), 300),
                hint="Check that Docker is available and the image can be pulled.",
            )
        ]
    findings: list[Finding] = []
    text, hits = redact_text(raw.get("output", ""))
    exit_code = raw.get("exit_code")
    timed_out = bool(raw.get("timed_out"))
    oom = exit_code == 137 and not timed_out
    if timed_out:
        findings.append(
            Finding(
                rule="sandbox.timeout",
                severity=Severity.MEDIUM,
                title="The project's command did not finish in time",
                evidence=f"limit {config.timeout_seconds}s",
                hint="A hang or busy loop in a change is worth a look.",
            )
        )
    if oom:
        findings.append(
            Finding(
                rule="sandbox.resource-limit",
                severity=Severity.LOW,
                title="The project's command was killed, possibly by the memory limit",
                evidence=f"exit status {exit_code}",
            )
        )
    match = NETWORK_ATTEMPT.search(text)
    if match:
        line = next((ln for ln in text.splitlines() if match.group(0) in ln), match.group(0))
        findings.append(
            Finding(
                rule="sandbox.network-attempt",
                severity=Severity.MEDIUM,
                title="The change tried to use the network inside the sandbox",
                evidence=clip(line.strip(), 200),
                hint="Tests that reach out to the network need a closer look.",
            )
        )
    for rule in sorted({rule for rule, _ in hits}):
        severity = max(sev for r, sev in hits if r == rule)
        findings.append(
            Finding(
                rule="secret.sandbox-output",
                severity=severity,
                title="The command printed something that looks like a secret",
                evidence=rule,
                hint="Check what the change prints.",
            )
        )
    if raw.get("output_overflow"):
        findings.append(
            Finding(
                rule="sandbox.output-flood",
                severity=Severity.LOW,
                title="The command produced a very large amount of output",
            )
        )
    if exit_code not in (0, None) and not timed_out and not oom:
        findings.append(
            Finding(
                rule="sandbox.command-failed",
                severity=Severity.INFO,
                title="The project's command failed",
                evidence=f"exit status {exit_code}",
            )
        )
    summary = {
        **base,
        "ran": True,
        "exit_code": exit_code,
        "duration_seconds": raw.get("duration_seconds"),
        "timed_out": timed_out,
        "oom_suspected": oom,
        "output_truncated": len(text) > EVIDENCE_TAIL or bool(raw.get("output_overflow")),
        "output_tail": text[-EVIDENCE_TAIL:],
    }
    return summary, findings


def run_sandbox(repo: str | Path, config: SandboxConfig) -> tuple[dict[str, Any], list[Finding]]:
    if not config.enabled:
        return {"ran": False, "reason": "disabled"}, []
    if shutil.which(config.docker) is None and not Path(config.docker).exists():
        return summarize(config, {"ran": False, "reason": "docker was not found"})
    workspace = prepare_workspace(Path(repo).resolve(), config.max_repo_mb)
    try:
        raw = run_container(config, workspace)
    finally:
        shutil.rmtree(workspace.parent, ignore_errors=True)
    return summarize(config, raw)


def apply_to_evidence(evidence: Evidence, summary: dict[str, Any], findings: list[Finding]) -> None:
    evidence.sandbox = summary
    known = {f.id for f in evidence.findings}
    evidence.findings.extend(f for f in findings if f.id not in known)
    if not summary.get("ran") and summary.get("reason") != "disabled":
        if "sandbox" not in evidence.truncated:
            evidence.truncated.append("sandbox")
