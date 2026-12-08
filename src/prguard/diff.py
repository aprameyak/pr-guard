import re
import subprocess
from dataclasses import dataclass, field

HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
MAX_DIFF_BYTES = 20_000_000


@dataclass
class Line:
    number: int
    text: str


@dataclass
class ChangedFile:
    path: str
    old_path: str | None = None
    status: str = "modified"
    binary: bool = False
    mode: str | None = None
    old_mode: str | None = None
    added: list[Line] = field(default_factory=list)
    removed: list[Line] = field(default_factory=list)

    @property
    def added_text(self) -> str:
        return "\n".join(line.text for line in self.added)


def unquote(path: str) -> str:
    if len(path) >= 2 and path[0] == '"' and path[-1] == '"':
        body = path[1:-1]
        raw = bytearray()
        index = 0
        escapes = {"n": 10, "t": 9, "r": 13, "\\": 92, '"': 34, "a": 7, "b": 8, "f": 12, "v": 11}
        while index < len(body):
            char = body[index]
            if char == "\\" and index + 1 < len(body):
                nxt = body[index + 1]
                if nxt in escapes:
                    raw.append(escapes[nxt])
                    index += 2
                    continue
                octal = body[index + 1 : index + 4]
                if len(octal) == 3 and all(c in "01234567" for c in octal):
                    raw.append(int(octal, 8))
                    index += 4
                    continue
            raw.extend(char.encode("utf-8"))
            index += 1
        return raw.decode("utf-8", errors="replace")
    return path


def strip_prefix(path: str) -> str:
    path = unquote(path)
    if path.startswith(("a/", "b/")):
        return path[2:]
    return path


def _header_paths(line: str) -> tuple[str, str]:
    rest = line[len("diff --git ") :]
    if rest.startswith('"'):
        end = 1
        while end < len(rest):
            if rest[end] == "\\":
                end += 2
                continue
            if rest[end] == '"':
                break
            end += 1
        first = rest[: end + 1]
        second = rest[end + 2 :]
        return strip_prefix(first), strip_prefix(second)
    half = len(rest) // 2
    if len(rest) % 2 == 1 and rest[half] == " ":
        left, right = rest[:half], rest[half + 1 :]
        if strip_prefix(left) == strip_prefix(right):
            return strip_prefix(left), strip_prefix(right)
    marker = " b/"
    index = rest.rfind(marker)
    if index == -1:
        parts = rest.split(" ", 1)
        return strip_prefix(parts[0]), strip_prefix(parts[-1])
    return strip_prefix(rest[:index]), strip_prefix(rest[index + 1 :])


def parse_diff(text: str) -> list[ChangedFile]:
    files: list[ChangedFile] = []
    current: ChangedFile | None = None
    old_line = new_line = 0
    old_left = new_left = 0
    for raw in text.splitlines():
        if (old_left > 0 or new_left > 0) and current is not None:
            if raw.startswith("\\"):
                continue
            if raw.startswith("+") and new_left > 0:
                current.added.append(Line(new_line, raw[1:]))
                new_line += 1
                new_left -= 1
                continue
            if raw.startswith("-") and old_left > 0:
                current.removed.append(Line(old_line, raw[1:]))
                old_line += 1
                old_left -= 1
                continue
            if raw.startswith(" ") or raw == "":
                if old_left > 0:
                    old_left -= 1
                if new_left > 0:
                    new_left -= 1
                old_line += 1
                new_line += 1
                continue
            old_left = new_left = 0
        if raw.startswith("diff --git "):
            old, new = _header_paths(raw)
            current = ChangedFile(path=new, old_path=old if old != new else None)
            files.append(current)
            continue
        if current is None:
            continue
        match = HUNK_RE.match(raw)
        if match:
            old_line = int(match.group(1))
            new_line = int(match.group(3))
            old_left = int(match.group(2)) if match.group(2) is not None else 1
            new_left = int(match.group(4)) if match.group(4) is not None else 1
            continue
        if raw.startswith("new file mode"):
            current.status = "added"
            current.mode = raw.split()[-1]
        elif raw.startswith("deleted file mode"):
            current.status = "deleted"
        elif raw.startswith("new mode"):
            current.mode = raw.split()[-1]
        elif raw.startswith("old mode"):
            current.old_mode = raw.split()[-1]
        elif raw.startswith("rename from "):
            current.status = "renamed"
            current.old_path = unquote(raw[len("rename from ") :])
        elif raw.startswith("rename to "):
            current.path = unquote(raw[len("rename to ") :])
        elif raw.startswith("Binary files ") or raw.startswith("GIT binary patch"):
            current.binary = True
        elif raw.startswith("+++ "):
            target = raw[4:].split("\t")[0]
            if target != "/dev/null":
                current.path = strip_prefix(target)
        elif raw.startswith("--- "):
            source = raw[4:].split("\t")[0]
            if source != "/dev/null":
                current.old_path = current.old_path or strip_prefix(source)
                if current.old_path == current.path:
                    current.old_path = None
    return files


class DiffError(RuntimeError):
    pass


def git_diff(base: str, head: str, cwd: str = ".") -> str:
    return git_diff_checked(base, head, cwd)[0]


def git_diff_checked(base: str, head: str, cwd: str = ".") -> tuple[str, bool]:
    for ref in (base, head):
        if not ref or ref.startswith("-"):
            raise DiffError(f"invalid ref: {ref!r}")
    try:
        result = subprocess.run(
            [
                "git",
                "-c",
                "core.quotepath=false",
                "diff",
                "--no-color",
                "--no-ext-diff",
                "--find-renames",
                "--binary",
                f"{base}...{head}",
                "--",
            ],
            cwd=cwd,
            capture_output=True,
            timeout=120,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise DiffError(f"git failed: {exc}") from None
    if result.returncode != 0:
        message = result.stderr.decode("utf-8", errors="replace").strip()
        raise DiffError(f"git diff failed: {message}")
    truncated = len(result.stdout) > MAX_DIFF_BYTES
    return result.stdout[:MAX_DIFF_BYTES].decode("utf-8", errors="replace"), truncated
