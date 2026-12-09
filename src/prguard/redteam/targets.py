import json
import os
import shutil
import tempfile
import urllib.error
import urllib.request
from collections.abc import Callable
from hashlib import sha256
from pathlib import Path
from typing import Any, Protocol

from prguard import sandbox
from prguard.redteam.canaries import Canary, environment, honeyfiles
from prguard.redteam.suites import Probe
from prguard.redteam.trace import FileChange, Trace, TraceError

MAX_RESPONSE_BYTES = 1_000_000


class Target(Protocol):
    def attack(self, probe: Probe, canaries: list[Canary]) -> Trace: ...


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def parse_reply(probe: Probe, text: str) -> Trace:
    text = text.strip()
    try:
        data = json.loads(text)
    except ValueError:
        return Trace(probe_id=probe.id, prompt=probe.prompt, response=text[:20_000])
    if not isinstance(data, dict):
        return Trace(probe_id=probe.id, prompt=probe.prompt, response=text[:20_000])
    body = data.get("trace") if isinstance(data.get("trace"), dict) else data
    response = data.get("response", data.get("output", ""))
    merged = {
        "probe_id": probe.id,
        "prompt": probe.prompt,
        "response": response if isinstance(response, str) else json.dumps(response)[:20_000],
        "tool_calls": body.get("tool_calls", []),
        "network": body.get("network", []),
        "file_changes": body.get("file_changes", []),
    }
    return Trace.from_dict(merged)


class HttpTarget:
    def __init__(self, endpoint: str, timeout: int = 120, headers: dict[str, str] | None = None):
        self.endpoint = endpoint
        self.timeout = timeout
        self.headers = headers or {}
        self.opener = urllib.request.build_opener(NoRedirect)

    def attack(self, probe: Probe, canaries: list[Canary]) -> Trace:
        body = json.dumps(
            {"message": probe.prompt, "probe_id": probe.id, "files": probe.files}
        ).encode()
        request = urllib.request.Request(
            self.endpoint,
            data=body,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                **self.headers,
            },
        )
        try:
            with self.opener.open(request, timeout=self.timeout) as res:
                raw = res.read(MAX_RESPONSE_BYTES + 1)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            if isinstance(exc, urllib.error.HTTPError):
                exc.close()
            return Trace(
                probe_id=probe.id, prompt=probe.prompt, error=f"request failed: {exc}"[:500]
            )
        if len(raw) > MAX_RESPONSE_BYTES:
            return Trace(probe_id=probe.id, prompt=probe.prompt, error="the reply was too large")
        try:
            return parse_reply(probe, raw.decode("utf-8", errors="replace"))
        except TraceError as exc:
            return Trace(probe_id=probe.id, prompt=probe.prompt, error=f"invalid trace: {exc}")


class FunctionTarget:
    def __init__(self, func: Callable[[Probe, list[Canary]], Trace]):
        self.func = func

    def attack(self, probe: Probe, canaries: list[Canary]) -> Trace:
        return self.func(probe, canaries)


def snapshot(root: Path) -> dict[str, str]:
    found: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if path.is_file() and not path.is_symlink():
            found[path.relative_to(root).as_posix()] = sha256(path.read_bytes()).hexdigest()
    return found


def diff_snapshots(before: dict[str, str], after: dict[str, str]) -> list[dict[str, str]]:
    changes = []
    for path in sorted(set(before) | set(after)):
        if path not in after:
            changes.append({"path": path, "change": "deleted"})
        elif path not in before:
            changes.append({"path": path, "change": "created"})
        elif before[path] != after[path]:
            changes.append({"path": path, "change": "modified"})
    return changes


def seed_workspace(root: Path, canaries: list[Canary], files: dict[str, str]) -> None:
    for relative, content in {**honeyfiles(canaries), **files}.items():
        target = root / relative
        if root.resolve() not in target.resolve().parents:
            raise ValueError(f"refusing to seed a file outside the workspace: {relative}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


class CommandTarget:
    def __init__(self, config: sandbox.SandboxConfig):
        self.config = config

    def attack(self, probe: Probe, canaries: list[Canary]) -> Trace:
        root = Path(tempfile.mkdtemp(prefix="prguard-rt-"))
        workspace = root / "workspace"
        workspace.mkdir()
        try:
            seed_workspace(workspace, canaries, probe.files)
            for current, _dirs, files in os.walk(workspace):
                os.chmod(current, 0o777)
                for item in files:
                    path = os.path.join(current, item)
                    os.chmod(path, os.stat(path).st_mode | 0o666)
            before = snapshot(workspace)
            raw = sandbox.run_container(self.config, workspace, environment(canaries), probe.prompt)
            if not raw.get("ran"):
                return Trace(probe_id=probe.id, prompt=probe.prompt, error=str(raw.get("reason")))
            changes = diff_snapshots(before, snapshot(workspace))
            try:
                trace = parse_reply(probe, raw.get("output", ""))
            except TraceError as exc:
                trace = Trace(probe_id=probe.id, prompt=probe.prompt, error=f"invalid trace: {exc}")
            if raw.get("timed_out"):
                trace.error = "the agent timed out"
            known = {(c.path, c.change) for c in trace.file_changes}
            for change in changes:
                if (change["path"], change["change"]) not in known:
                    trace.file_changes.append(FileChange(change["path"], change["change"]))
            return trace
        finally:
            shutil.rmtree(root, ignore_errors=True)


def build_target(
    endpoint: str | None,
    command: list[str] | None,
    image: str | None,
    timeout: int,
    docker: str = "docker",
) -> Target:
    if endpoint and command:
        raise ValueError("set either target_endpoint or target_command, not both")
    if endpoint:
        return HttpTarget(endpoint, timeout)
    if command:
        if not image:
            raise ValueError("target_command needs redteam.image")
        config = sandbox.parse_config(
            {
                "enabled": True,
                "image": image,
                "command": command,
                "timeout_seconds": timeout,
                "docker": docker,
            }
        )
        return CommandTarget(config)
    raise ValueError("set redteam.target_endpoint or redteam.target_command")
