import json
import unittest

from prguard.detectors.dependencies import (
    detect,
    distance,
    lookalike,
    parse_requirement,
    source_kind,
    transposed,
)
from prguard.models import Severity
from tests.helpers import single


def scan(path, text, **kwargs):
    return detect(single(path, text, **kwargs))


def rules(findings):
    return sorted(f.rule for f in findings)


def by_rule(findings, rule):
    return [f for f in findings if f.rule == rule]


def package(**sections):
    return json.dumps({"name": "x", **sections}, indent=2) + "\n"


class NpmTest(unittest.TestCase):
    def test_new_dependency_is_low(self):
        text = package(dependencies={"left-pad": "^1.3.0"})
        findings = scan("package.json", text)
        self.assertEqual(rules(findings), ["dependency.added"])
        self.assertEqual(findings[0].severity, Severity.LOW)
        self.assertEqual(findings[0].line, 4)

    def test_only_added_lines_count(self):
        text = package(dependencies={"left-pad": "^1.3.0", "other": "1.0.0"})
        findings = scan("package.json", text, status="modified", changed=[4])
        self.assertEqual([f.evidence for f in findings], ["left-pad ^1.3.0"])

    def test_typosquat(self):
        text = package(dependencies={"lodahs": "1.0.0", "expres": "4.0.0", "reqeust": "1.0.0"})
        findings = by_rule(scan("package.json", text), "dependency.typosquat")
        self.assertEqual(len(findings), 3)
        self.assertEqual(findings[0].severity, Severity.HIGH)

    def test_popular_package_is_not_a_typosquat(self):
        text = package(dependencies={"lodash": "4.0.0", "request": "2.88.0"})
        self.assertEqual(by_rule(scan("package.json", text), "dependency.typosquat"), [])

    def test_scoped_packages_are_not_checked(self):
        text = package(dependencies={"@scope/lodahs": "1.0.0"})
        self.assertEqual(by_rule(scan("package.json", text), "dependency.typosquat"), [])

    def test_external_sources(self):
        text = package(
            dependencies={
                "a": "git+https://github.com/x/a.git",
                "b": "github:x/b",
                "c": "https://example.com/c.tgz",
                "d": "file:../d",
                "e": "x/e",
            }
        )
        self.assertEqual(len(by_rule(scan("package.json", text), "dependency.external-source")), 5)

    def test_insecure_source(self):
        text = package(dependencies={"a": "http://example.com/a.tgz"})
        findings = by_rule(scan("package.json", text), "dependency.insecure-source")
        self.assertEqual(findings[0].severity, Severity.HIGH)

    def test_unpinned(self):
        text = package(dependencies={"a": "*", "b": "latest"})
        self.assertEqual(len(by_rule(scan("package.json", text), "dependency.unpinned")), 2)

    def test_install_scripts(self):
        text = package(scripts={"postinstall": "node setup.js", "prepare": "husky", "test": "jest"})
        findings = by_rule(scan("package.json", text), "dependency.install-script")
        self.assertEqual(
            sorted((f.title, f.severity) for f in findings),
            [
                ("npm postinstall script added", Severity.HIGH),
                ("npm prepare script added", Severity.MEDIUM),
            ],
        )

    def test_invalid_json(self):
        self.assertEqual(rules(scan("package.json", "{nope")), ["dependency.unparsable"])

    def test_unreadable_manifest(self):
        from tests.helpers import make_ctx, make_file

        ctx = make_ctx([make_file("package.json", "{}")], {})
        self.assertEqual(rules(detect(ctx)), ["dependency.unreadable"])


class PipTest(unittest.TestCase):
    def test_requirements(self):
        text = "requests==2.31.0\nflask>=2\n# comment\n\n-r other.txt\n"
        findings = scan("requirements.txt", text)
        self.assertEqual(rules(findings), ["dependency.added", "dependency.added"])

    def test_typosquat_and_normalisation(self):
        findings = scan("requirements.txt", "reqeusts==1.0\npython_dateutil==2.8\nnumpyy\n")
        names = [f.title for f in by_rule(findings, "dependency.typosquat")]
        self.assertEqual(len(names), 2)
        self.assertTrue(any("requests" in n for n in names))
        self.assertTrue(any("numpy" in n for n in names))

    def test_vcs_and_url_requirements(self):
        text = "git+https://github.com/x/y.git#egg=y\nz @ https://example.com/z.whl\n-e .\n"
        findings = scan("requirements.txt", text)
        self.assertEqual(len(by_rule(findings, "dependency.external-source")), 2)

    def test_extra_index_url(self):
        findings = scan(
            "requirements.txt", "--extra-index-url https://evil.example/simple\nrequests\n"
        )
        self.assertEqual(by_rule(findings, "dependency.index-url")[0].severity, Severity.HIGH)

    def test_dev_requirement_files(self):
        findings = scan("requirements-dev.txt", "pytest\n")
        self.assertEqual(rules(findings), ["dependency.added", "dependency.unpinned"])
        self.assertEqual(by_rule(findings, "dependency.unpinned")[0].severity, Severity.LOW)

    def test_parse_requirement(self):
        self.assertEqual(
            parse_requirement("requests[security]>=2 ; python_version>'3'"), ("requests", ">=2")
        )
        self.assertIsNone(parse_requirement("# note"))
        self.assertIsNone(parse_requirement("-r base.txt"))


class PyprojectTest(unittest.TestCase):
    TEXT = (
        '[project]\nname = "x"\ndependencies = [\n  "requests>=2",\n  "reqeusts",\n]\n'
        '[build-system]\nrequires = ["setuptools>=68"]\n'
    )

    def test_project_dependencies(self):
        findings = scan("pyproject.toml", self.TEXT)
        self.assertEqual(len(by_rule(findings, "dependency.added")), 3)
        self.assertEqual(len(by_rule(findings, "dependency.typosquat")), 1)

    def test_poetry_git_dependency(self):
        text = '[tool.poetry.dependencies]\npython = "^3.11"\nfoo = {git = "https://x/foo.git"}\n'
        findings = scan("pyproject.toml", text)
        self.assertEqual(len(by_rule(findings, "dependency.external-source")), 1)

    def test_in_tree_backend(self):
        text = '[build-system]\nrequires = []\nbuild-backend = "b"\nbackend-path = ["tools"]\n'
        findings = by_rule(scan("pyproject.toml", text), "dependency.in-tree-backend")
        self.assertEqual(len(findings), 1)

    def test_invalid_toml(self):
        self.assertEqual(rules(scan("pyproject.toml", "[x")), ["dependency.unparsable"])


class CargoGoTest(unittest.TestCase):
    def test_cargo_dependencies(self):
        text = (
            '[package]\nname = "x"\n[dependencies]\nserde = "1"\n'
            'evil = { git = "https://x/evil" }\nlocal = { path = "../local" }\n'
        )
        findings = scan("Cargo.toml", text)
        self.assertEqual(len(by_rule(findings, "dependency.added")), 3)
        self.assertEqual(len(by_rule(findings, "dependency.external-source")), 2)

    def test_cargo_patch(self):
        text = '[package]\nname = "x"\n[patch.crates-io]\nserde = { path = "x" }\n'
        self.assertEqual(len(by_rule(scan("Cargo.toml", text), "dependency.override")), 1)

    def test_build_script(self):
        self.assertEqual(rules(scan("build.rs", "fn main() {}\n")), ["dependency.build-script"])

    def test_go_mod(self):
        text = (
            "module x\n\ngo 1.22\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.0\n)\n"
            "replace github.com/a/b => github.com/c/d v1.0.0\n"
        )
        findings = scan("go.mod", text)
        self.assertEqual(len(by_rule(findings, "dependency.added")), 1)
        self.assertEqual(len(by_rule(findings, "dependency.override")), 1)


class SetupPyTest(unittest.TestCase):
    def test_setup_py_with_custom_install_command(self):
        text = "from setuptools import setup\nsetup(cmdclass={'install': Evil})\n"
        findings = scan("setup.py", text)
        self.assertEqual(rules(findings), ["dependency.build-script"])
        self.assertEqual(findings[0].line, 2)

    def test_plain_setup_py_is_quiet(self):
        self.assertEqual(scan("setup.py", "from setuptools import setup\nsetup()\n"), [])


class HelpersTest(unittest.TestCase):
    def test_distance(self):
        self.assertEqual(distance("lodash", "lodash"), 0)
        self.assertEqual(distance("lodash", "lodahs"), 2)
        self.assertEqual(distance("lodash", "lodas"), 1)
        self.assertGreater(distance("a", "abcdef"), 2)

    def test_transposed(self):
        self.assertTrue(transposed("lodahs", "lodash"))
        self.assertFalse(transposed("lodash", "lodash"))
        self.assertFalse(transposed("lodasx", "lodash"))

    def test_lookalike(self):
        self.assertEqual(lookalike("expres", "npm"), "express")
        self.assertIsNone(lookalike("express", "npm"))
        self.assertIsNone(lookalike("zzzzzzzz", "npm"))

    def test_source_kind(self):
        self.assertIsNone(source_kind("^1.2.3"))
        self.assertIsNone(source_kind(">=2,<3"))
        self.assertEqual(source_kind("http://x"), "insecure")
        self.assertEqual(source_kind("git+https://x"), "external")


if __name__ == "__main__":
    unittest.main()
