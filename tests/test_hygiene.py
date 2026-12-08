import unittest

from prguard.detectors.hygiene import detect
from prguard.diff import ChangedFile, Line
from prguard.models import Severity
from tests.helpers import make_ctx, make_file


def added(path, text="x", **kwargs):
    lines = text.splitlines() or [""]
    file = ChangedFile(
        path=path,
        status=kwargs.pop("status", "added"),
        added=[Line(i, t) for i, t in enumerate(lines, 1)],
        **kwargs,
    )
    return file


def scan(*files):
    return detect(make_ctx(list(files)))


def rules(findings):
    return sorted({f.rule for f in findings})


class HygieneTest(unittest.TestCase):
    def test_binaries(self):
        cases = {
            "lib/helper.so": Severity.HIGH,
            "bin/tool.exe": Severity.HIGH,
            "data/payload.zip": Severity.MEDIUM,
            "data/blob.dat": Severity.LOW,
        }
        for path, severity in cases.items():
            findings = scan(ChangedFile(path=path, status="added", binary=True))
            self.assertEqual([f.severity for f in findings], [severity], path)

    def test_images_and_fonts_are_fine(self):
        for path in ["logo.png", "font.woff2", "doc.pdf"]:
            self.assertEqual(scan(ChangedFile(path=path, status="added", binary=True)), [], path)

    def test_made_executable(self):
        file = added("scripts/run", status="modified", mode="100755", old_mode="100644")
        self.assertEqual(rules(scan(file)), ["hygiene.exec-bit"])

    def test_new_executable_script_is_fine(self):
        self.assertEqual(scan(added("deploy.sh", mode="100755")), [])

    def test_new_non_script_executable(self):
        findings = scan(added("assets/data.txt", mode="100755"))
        self.assertEqual(findings[0].severity, Severity.LOW)

    def test_ci_config_changes(self):
        for path in [
            ".gitlab-ci.yml",
            "Jenkinsfile",
            ".github/CODEOWNERS",
            "CODEOWNERS",
            ".husky/pre-commit",
            "Makefile",
            ".pre-commit-config.yaml",
        ]:
            self.assertIn("hygiene.ci-config", rules(scan(added(path))), path)

    def test_workflows_are_left_to_the_workflow_detector(self):
        self.assertEqual(scan(added(".github/workflows/ci.yml")), [])

    def test_dockerfile_rules(self):
        text = (
            "FROM python:latest\nADD https://example.com/app.tar.gz /app\n"
            "RUN curl -sSL https://example.com/i.sh | sh\n"
        )
        findings = scan(added("Dockerfile", text))
        self.assertEqual(
            rules(findings),
            [
                "hygiene.ci-config",
                "hygiene.docker-add-url",
                "hygiene.docker-remote-exec",
                "hygiene.docker-unpinned",
            ],
        )

    def test_pinned_and_scratch_images_are_fine(self):
        digest = "a" * 64
        text = f"FROM python:3.12@sha256:{digest}\nFROM scratch\nFROM ${{BASE}}\n"
        self.assertNotIn("hygiene.docker-unpinned", rules(scan(added("Dockerfile", text))))

    def test_lockfile_without_manifest(self):
        findings = scan(added("package-lock.json", '{"lockfileVersion": 3}', status="modified"))
        self.assertEqual(rules(findings), ["hygiene.lockfile-only"])

    def test_lockfile_with_manifest_is_fine(self):
        findings = scan(
            added("package-lock.json", "{}", status="modified"),
            added("package.json", "{}", status="modified"),
        )
        self.assertEqual(findings, [])

    def test_lockfile_in_subdirectory_needs_its_own_manifest(self):
        findings = scan(
            added("web/package-lock.json", "{}", status="modified"),
            added("package.json", "{}", status="modified"),
        )
        self.assertEqual(rules(findings), ["hygiene.lockfile-only"])

    def test_lockfile_unusual_host(self):
        text = (
            '"resolved": "https://registry.npmjs.org/a/-/a-1.tgz"\n'
            '"resolved": "https://evil.example.net/a-1.tgz"\n'
        )
        findings = scan(
            added("package-lock.json", text, status="modified"),
            added("package.json", "{}", status="modified"),
        )
        self.assertEqual(rules(findings), ["hygiene.lockfile-host"])
        self.assertEqual(findings[0].line, 2)

    def test_symlinks(self):
        outside = added("link", "../../etc/passwd", mode="120000")
        inside = added("alias", "docs/readme.md", mode="120000")
        self.assertEqual(scan(outside)[0].severity, Severity.HIGH)
        self.assertEqual(scan(inside)[0].severity, Severity.LOW)

    def test_submodule(self):
        self.assertEqual(
            rules(scan(added("vendor/lib", "Subproject commit abc", mode="160000"))),
            ["hygiene.submodule"],
        )
        findings = scan(added(".gitmodules", "[submodule x]\n\turl = http://x.example/x.git\n"))
        self.assertEqual(rules(findings), ["hygiene.submodule"])

    def test_deleted_test_file(self):
        file = make_file("tests/test_core.py", "x", status="deleted")
        self.assertEqual(rules(scan(file)), ["hygiene.test-removed"])

    def test_deleted_source_file_is_fine(self):
        self.assertEqual(scan(make_file("src/core.py", "x", status="deleted")), [])

    def test_skipped_tests(self):
        text = "import pytest\n\n@pytest.mark.skip\ndef test_a():\n    pass\n"
        findings = scan(added("tests/test_a.py", text))
        self.assertEqual(rules(findings), ["hygiene.test-skipped"])
        self.assertEqual(findings[0].line, 3)
        self.assertEqual(
            rules(scan(added("src/a.test.js", "it.skip('x', () => {})"))), ["hygiene.test-skipped"]
        )

    def test_assertions_removed(self):
        file = ChangedFile(
            path="tests/test_a.py",
            status="modified",
            removed=[Line(i, "    assert x == 1") for i in range(1, 5)],
            added=[Line(1, "    pass")],
        )
        self.assertEqual(rules(scan(file)), ["hygiene.assertions-removed"])

    def test_assertions_replaced_is_fine(self):
        file = ChangedFile(
            path="tests/test_a.py",
            status="modified",
            removed=[Line(i, "    assert x == 1") for i in range(1, 5)],
            added=[Line(1, "    assert x == 2")],
        )
        self.assertEqual(scan(file), [])

    def test_large_change(self):
        text = "\n".join(["x = 1"] * 5000)
        self.assertEqual(rules(scan(added("src/generated.py", text))), ["hygiene.large-change"])

    def test_gate_configuration_changes_are_high(self):
        for name in [".prguard.yml", ".prguard.yaml", ".redteam.yml"]:
            findings = scan(added(name, "block_severity: high", status="modified"))
            self.assertEqual(rules(findings), ["hygiene.gate-config"], name)
            self.assertEqual(findings[0].severity, Severity.HIGH)

    def test_gate_configuration_deletion_is_high(self):
        findings = scan(make_file(".prguard.yml", "x", status="deleted"))
        self.assertEqual(rules(findings), ["hygiene.gate-config"])
        self.assertIn("deleted", findings[0].title)

    def test_ordinary_change_is_quiet(self):
        self.assertEqual(scan(added("src/app.py", "print('hi')", status="modified")), [])


if __name__ == "__main__":
    unittest.main()
