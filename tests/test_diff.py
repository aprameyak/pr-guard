import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from prguard.diff import DiffError, git_diff, parse_diff, unquote

MODIFY = """diff --git a/src/app.py b/src/app.py
index 111..222 100644
--- a/src/app.py
+++ b/src/app.py
@@ -1,4 +1,5 @@
 import os
-import sys
+import json
+import re

 def main():
@@ -20,2 +21,3 @@ def other():
     pass
+    return 1
\\ No newline at end of file
"""

NEW_AND_DELETE = """diff --git a/new.txt b/new.txt
new file mode 100755
index 0000000..333
--- /dev/null
+++ b/new.txt
@@ -0,0 +1,2 @@
+hello
+world
diff --git a/old.txt b/old.txt
deleted file mode 100644
index 444..0000000
--- a/old.txt
+++ /dev/null
@@ -1 +0,0 @@
-bye
"""

RENAME = """diff --git a/a.txt b/b.txt
similarity index 90%
rename from a.txt
rename to b.txt
index 1..2 100644
--- a/a.txt
+++ b/b.txt
@@ -1 +1 @@
-one
+two
"""

BINARY = """diff --git a/logo.png b/logo.png
new file mode 100644
index 0000000..5
Binary files /dev/null and b/logo.png differ
"""


class ParseTest(unittest.TestCase):
    def test_modified_file_line_numbers(self):
        (file,) = parse_diff(MODIFY)
        self.assertEqual(file.path, "src/app.py")
        self.assertEqual(file.status, "modified")
        self.assertEqual([(line.number, line.text) for line in file.added][:2],
                         [(2, "import json"), (3, "import re")])
        self.assertEqual(file.removed[0].number, 2)
        self.assertEqual(file.removed[0].text, "import sys")
        self.assertEqual(file.added[-1].number, 22)
        self.assertEqual(file.added[-1].text, "    return 1")

    def test_no_newline_marker_is_ignored(self):
        (file,) = parse_diff(MODIFY)
        self.assertNotIn("No newline", file.added_text)

    def test_new_and_deleted_files(self):
        added, deleted = parse_diff(NEW_AND_DELETE)
        self.assertEqual((added.path, added.status, added.mode), ("new.txt", "added", "100755"))
        self.assertEqual([line.text for line in added.added], ["hello", "world"])
        self.assertEqual((deleted.path, deleted.status), ("old.txt", "deleted"))
        self.assertEqual([line.text for line in deleted.removed], ["bye"])

    def test_rename(self):
        (file,) = parse_diff(RENAME)
        self.assertEqual((file.old_path, file.path, file.status), ("a.txt", "b.txt", "renamed"))
        self.assertEqual(file.added[0].text, "two")

    def test_binary(self):
        (file,) = parse_diff(BINARY)
        self.assertTrue(file.binary)
        self.assertEqual(file.path, "logo.png")
        self.assertEqual(file.added, [])

    def test_added_line_that_looks_like_a_header(self):
        text = (
            "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1,2 @@\n"
            " keep\n+++ not a header\n"
        )
        (file,) = parse_diff(text)
        self.assertEqual([line.text for line in file.added], ["++ not a header"])

    def test_paths_with_spaces(self):
        text = (
            "diff --git a/dir/my file.txt b/dir/my file.txt\n"
            "--- a/dir/my file.txt\n+++ b/dir/my file.txt\n@@ -0,0 +1 @@\n+x\n"
        )
        (file,) = parse_diff(text)
        self.assertEqual(file.path, "dir/my file.txt")

    def test_quoted_paths(self):
        text = (
            'diff --git "a/caf\\303\\251.txt" "b/caf\\303\\251.txt"\n'
            'new file mode 100644\n--- /dev/null\n+++ "b/caf\\303\\251.txt"\n@@ -0,0 +1 @@\n+x\n'
        )
        (file,) = parse_diff(text)
        self.assertEqual(file.path, "café.txt")

    def test_empty_and_garbage(self):
        self.assertEqual(parse_diff(""), [])
        self.assertEqual(parse_diff("not a diff\nat all"), [])

    def test_unquote(self):
        self.assertEqual(unquote('"a\\tb"'), "a\tb")
        self.assertEqual(unquote("plain"), "plain")


class GitDiffTest(unittest.TestCase):
    def run_git(self, cwd, *args):
        env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@example.com",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@example.com",
        }
        subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, env=env)

    def test_git_diff_between_branches(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.run_git(tmp, "init", "-q", "-b", "main")
            Path(tmp, "a.txt").write_text("one\n")
            self.run_git(tmp, "add", ".")
            self.run_git(tmp, "commit", "-q", "-m", "first")
            self.run_git(tmp, "checkout", "-q", "-b", "feature")
            Path(tmp, "a.txt").write_text("one\ntwo\n")
            Path(tmp, "b.txt").write_text("new\n")
            self.run_git(tmp, "add", ".")
            self.run_git(tmp, "commit", "-q", "-m", "second")
            files = parse_diff(git_diff("main", "feature", tmp))
            by_path = {f.path: f for f in files}
            self.assertEqual(sorted(by_path), ["a.txt", "b.txt"])
            self.assertEqual(by_path["a.txt"].added[0].text, "two")
            self.assertEqual(by_path["b.txt"].status, "added")

    def test_rejects_option_like_refs(self):
        with self.assertRaises(DiffError):
            git_diff("--output=x", "HEAD")

    def test_unknown_ref_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.run_git(tmp, "init", "-q", "-b", "main")
            with self.assertRaises(DiffError):
                git_diff("nope", "also-nope", tmp)


if __name__ == "__main__":
    unittest.main()
