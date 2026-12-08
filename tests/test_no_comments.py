import io
import tokenize
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", "corpus", "build", "dist", ".venv", "__pycache__"}


def tracked_files(*suffixes):
    for path in ROOT.rglob("*"):
        if not path.is_file() or path.suffix not in suffixes:
            continue
        if SKIP_DIRS & set(path.relative_to(ROOT).parts):
            continue
        if any(part.endswith(".egg-info") for part in path.parts):
            continue
        yield path


class NoCommentsTest(unittest.TestCase):
    def test_python_has_no_comments(self):
        offenders = []
        for path in tracked_files(".py"):
            source = path.read_text(encoding="utf-8")
            for token in tokenize.generate_tokens(io.StringIO(source).readline):
                if token.type == tokenize.COMMENT and not token.string.startswith("#!"):
                    offenders.append(f"{path.relative_to(ROOT)}:{token.start[0]}")
        self.assertEqual(offenders, [])

    def test_config_files_have_no_comments(self):
        offenders = []
        for path in tracked_files(".yml", ".yaml", ".toml"):
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if line.lstrip().startswith("#"):
                    offenders.append(f"{path.relative_to(ROOT)}:{number}")
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
