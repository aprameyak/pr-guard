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
