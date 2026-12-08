import os
import subprocess
import tempfile
from pathlib import Path

from prguard.context import ScanContext
from prguard.diff import ChangedFile, Line


def make_file(path, text, status="added", changed=None):
    lines = text.splitlines()
    numbers = range(1, len(lines) + 1) if changed is None else changed
    added = [Line(n, lines[n - 1]) for n in numbers if 1 <= n <= len(lines)]
    return ChangedFile(path=path, status=status, added=added)


def make_ctx(files, contents=None, pr=None):
    contents = contents or {}
    return ScanContext(files=files, pr=pr or {}, reader=lambda path: contents.get(path))


def single(path, text, status="added", changed=None, pr=None):
    file = make_file(path, text, status, changed)
    return make_ctx([file], {path: text}, pr)


def git(cwd, *args):
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.com",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.com",
    }
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, env=env)


def make_repo(base_files, head_files):
    tmp = tempfile.TemporaryDirectory()
    root = tmp.name
    git(root, "init", "-q", "-b", "main")
    for path, text in base_files.items():
        target = Path(root, path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "base", "--allow-empty")
    git(root, "checkout", "-q", "-b", "feature")
    for path, text in head_files.items():
        target = Path(root, path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "head", "--allow-empty")
    return tmp
