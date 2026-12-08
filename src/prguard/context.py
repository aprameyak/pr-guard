import os
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from prguard.diff import ChangedFile

MAX_FILE_BYTES = 1_000_000

Reader = Callable[[str], str | None]


def dir_reader(root: str | os.PathLike[str]) -> Reader:
    base = Path(root).resolve()

    def read(path: str) -> str | None:
        target = base / path
        try:
            if target.is_symlink():
                return None
            resolved = target.resolve()
            resolved.relative_to(base)
            if not resolved.is_file() or resolved.stat().st_size > MAX_FILE_BYTES:
                return None
            return resolved.read_text(encoding="utf-8", errors="replace")
        except (OSError, ValueError):
            return None

    return read


def no_reader(_path: str) -> str | None:
    return None


@dataclass
class ScanContext:
    files: list[ChangedFile]
    pr: dict[str, str] = field(default_factory=dict)
    reader: Reader = no_reader

    def read(self, path: str) -> str | None:
        return self.reader(path)

    def added_lines(self, path: str) -> set[int]:
        for file in self.files:
            if file.path == path:
                return {line.number for line in file.added}
        return set()
