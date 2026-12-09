import json
import os
import shutil
import stat
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

from prguard import sandbox
from prguard.cli import main
from prguard.models import Evidence, Finding, Outcome, Severity
from prguard.sandbox import SandboxConfig, SandboxError, parse_config
from prguard.verdict import decide
from prguard.config import Config

DIGEST = "a" * 64
IMAGE = f"python:3.12-slim@sha256:{DIGEST}"


def enabled(**overrides):
    data = {"enabled": True, "image": IMAGE, "command": "python -m unittest"}
    data.update(overrides)
    return data


STUB = """#!/usr/bin/env python3
import os, sys, time
here = os.path.dirname(os.path.abspath(__file__))
log = os.path.join(here, "log")
args = sys.argv[1:]
flag = os.path.join(here, "killed")
if args and args[0] == "kill":
    open(log, "a").write("killed " + args[1] + "\\n")
    open(flag, "w").write("1")
    sys.exit(0)
open(log, "a").write(" ".join(args) + "\\n")
mode = open(os.path.join(here, "mode")).read().strip()
if mode == "ok":
    print("ran fine")
elif mode == "fail":
    print("1 test failed")
    sys.exit(1)
elif mode == "net":
    print("urllib.error.URLError: Temporary failure in name resolution")
    sys.exit(1)
elif mode == "secret":
    print("token=AKIA" + "ABCDEFGHIJKLMNOP")
elif mode == "oom":
    sys.exit(137)
elif mode == "hang":
    for _ in range(1200):
        if os.path.exists(flag):
            sys.exit(137)
        time.sleep(0.05)
elif mode == "flood":
    sys.stdout.write("x" * 1_000_000)
    sys.stdout.flush()
    for _ in range(1200):
        if os.path.exists(flag):
            sys.exit(137)
        time.sleep(0.05)
"""


class StubDocker:
    def __init__(self, test):
        self.dir = tempfile.mkdtemp()
        test.addCleanup(shutil.rmtree, self.dir, True)
        self.path = os.path.join(self.dir, "docker")
        Path(self.path).write_text(STUB)
        os.chmod(self.path, os.stat(self.path).st_mode | stat.S_IXUSR)
        self.log = os.path.join(self.dir, "log")
        self.mode_file = os.path.join(self.dir, "mode")
        Path(self.log).touch()
        self.mode("ok")

    def mode(self, value):
        Path(self.mode_file).write_text(value)

    def calls(self):
        return Path(self.log).read_text().splitlines()


class ConfigTest(unittest.TestCase):
    def test_disabled_by_default(self):
        self.assertFalse(parse_config(None).enabled)
        self.assertFalse(parse_config({}).enabled)
        self.assertFalse(parse_config({"enabled": False, "image": "bad image"}).enabled)

    def test_valid_configuration(self):
        config = parse_config(enabled(timeout_seconds=30, memory="512m", cpus=1.5, pids=64))
        self.assertTrue(config.enabled and config.pinned and config.shell)
        self.assertEqual(config.command, ("sh", "-c", "python -m unittest"))
        self.assertEqual(
            (config.timeout_seconds, config.memory, config.cpus, config.pids), (30, "512m", 1.5, 64)
        )

    def test_list_commands_are_not_run_through_a_shell(self):
        config = parse_config(enabled(command=["python", "-m", "unittest"]))
        self.assertFalse(config.shell)
        self.assertEqual(config.command, ("python", "-m", "unittest"))

    def test_unpinned_image_is_allowed_but_flagged(self):
        self.assertFalse(parse_config(enabled(image="python:3.12")).pinned)

    def test_invalid_values_are_rejected(self):
        bad = [
            {"image": "--privileged"},
            {"image": "-v/:/host"},
            {"image": "a b"},
            {"image": "img;rm -rf /"},
            {"image": "UPPER"},
            {"image": 5},
            {"image": None},
            {"command": ""},
            {"command": []},
            {"command": [1]},
            {"command": [""]},
            {"command": None},
            {"timeout_seconds": 0},
            {"timeout_seconds": 99999},
            {"timeout_seconds": True},
            {"timeout_seconds": "60"},
            {"memory": "lots"},
            {"memory": "0m"},
            {"memory": "1g --privileged"},
            {"cpus": 0},
            {"cpus": 64},
            {"cpus": True},
            {"pids": 1},
            {"pids": 100000},
            {"runtime": "runsc --privileged"},
            {"runtime": 3},
            {"docker": "docker run"},
            {"docker": "$(evil)"},
            {"max_repo_mb": 0},
            {"max_repo_mb": 100000},
            {"enabled": "yes"},
            {"network": "host"},
            {"privileged": True},
            {"volumes": ["/:/host"]},
        ]
        for case in bad:
            with self.subTest(case=case), self.assertRaises(SandboxError):
                parse_config(
                    enabled(**case)
                    if "enabled" not in case
                    else case | {"image": IMAGE, "command": "x"}
                )


class CommandTest(unittest.TestCase):
    def build(self, **overrides):
        config = parse_config(enabled(**overrides))
        return sandbox.build_command(config, "prguard-test", "/tmp/ws/workspace")

    def test_isolation_flags_are_present(self):
        args = self.build()
        joined = " ".join(args)
        for needle in (
            "--network none",
            "--read-only",
            "--cap-drop ALL",
            "--security-opt no-new-privileges",
            "--user 65534:65534",
            "--pids-limit 256",
            "--memory 1g",
            "--memory-swap 1g",
            "--cpus 2",
            "--init",
            "--rm",
            "--workdir /workspace",
        ):
            self.assertIn(needle, joined)

    def test_nothing_dangerous_is_passed(self):
        joined = " ".join(self.build(runtime="runsc"))
        for needle in (
            "--privileged",
            "docker.sock",
            "--network host",
            "--pid ",
            "--ipc",
            "--cap-add",
            "--device",
            "-v ",
            "--volume",
            "--env-file",
        ):
            self.assertNotIn(needle, joined)
        self.assertEqual(joined.count("--mount"), 1)
        self.assertIn("--runtime runsc", joined)

    def test_only_fixed_environment_variables_are_set(self):
        args = self.build()
        envs = [args[i + 1] for i, a in enumerate(args) if a == "--env"]
        self.assertEqual(envs, ["HOME=/tmp", "CI=true"])

    def test_image_and_command_come_last_and_stay_separate(self):
        args = self.build(command=["python", "-c", "print(1); --privileged"])
        self.assertEqual(args[-4:], [IMAGE, "python", "-c", "print(1); --privileged"])
        shell = self.build(command="make test; echo $HOME")
        self.assertEqual(shell[-4:], [IMAGE, "sh", "-c", "make test; echo $HOME"])


class WorkspaceTest(unittest.TestCase):
    def test_copy_skips_git_and_keeps_symlinks_contained(self):
        with tempfile.TemporaryDirectory() as repo:
            root = Path(repo)
            (root / ".git").mkdir()
            (root / ".git" / "config").write_text("secret")
            (root / "src").mkdir()
            (root / "src" / "a.py").write_text("x")
            (root / "link").symlink_to("/etc/passwd")
            workspace = sandbox.prepare_workspace(root, 10)
            self.addCleanup(shutil.rmtree, workspace.parent, True)
            self.assertFalse((workspace / ".git").exists())
            self.assertTrue((workspace / "src" / "a.py").exists())
            self.assertTrue((workspace / "link").is_symlink())
            self.assertEqual(os.stat(workspace / "src").st_mode & 0o777, 0o777)
            self.assertTrue(os.stat(workspace / "src" / "a.py").st_mode & 0o006 == 0o006)
            (root / "src" / "a.py").write_text("changed")
            self.assertEqual((workspace / "src" / "a.py").read_text(), "x")

    def test_large_repositories_are_refused(self):
        with tempfile.TemporaryDirectory() as repo:
            (Path(repo) / "big.bin").write_bytes(b"0" * 2 * 1024 * 1024)
            with self.assertRaises(SandboxError):
                sandbox.prepare_workspace(Path(repo), 1)


class RunTest(unittest.TestCase):
    def setUp(self):
        self.stub = StubDocker(self)
        self.repo = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.repo, True)
        (Path(self.repo) / "a.txt").write_text("x")

    def config(self, **overrides):
        return parse_config(enabled(docker=self.stub.path, **overrides))

    def run_it(self, mode, **overrides):
        self.stub.mode(mode)
        return sandbox.run_sandbox(self.repo, self.config(**overrides))

    def test_successful_run(self):
        summary, findings = self.run_it("ok")
        self.assertTrue(summary["ran"])
        self.assertEqual(
            (summary["exit_code"], summary["timed_out"], summary["network"]), (0, False, "none")
        )
        self.assertIn("ran fine", summary["output_tail"])
        self.assertEqual(findings, [])
        call = self.stub.calls()[0]
        self.assertIn("--network none", call)
        self.assertIn("run", call.split()[0])

    def test_failed_command_is_informational(self):
        summary, findings = self.run_it("fail")
        self.assertEqual(summary["exit_code"], 1)
        self.assertEqual(
            [(f.rule, f.severity) for f in findings], [("sandbox.command-failed", Severity.INFO)]
        )

    def test_network_attempts_are_reported(self):
        _, findings = self.run_it("net")
        rules = {f.rule: f for f in findings}
        self.assertEqual(rules["sandbox.network-attempt"].severity, Severity.MEDIUM)
        self.assertIn("name resolution", rules["sandbox.network-attempt"].evidence)

    def test_secrets_in_output_are_redacted_and_reported(self):
        summary, findings = self.run_it("secret")
        self.assertNotIn("AKIA" + "ABCDEFGHIJKLMNOP", summary["output_tail"])
        found = [f for f in findings if f.rule == "secret.sandbox-output"]
        self.assertEqual(found[0].severity, Severity.CRITICAL)
        self.assertNotIn("ABCDEFGHIJKLMNOP", found[0].evidence)

    def test_memory_kill_is_suspected(self):
        summary, findings = self.run_it("oom")
        self.assertTrue(summary["oom_suspected"])
        self.assertEqual([f.rule for f in findings], ["sandbox.resource-limit"])

    def test_timeouts_kill_the_container(self):
        started = time.monotonic()
        summary, findings = self.run_it("hang", timeout_seconds=1)
        self.assertLess(time.monotonic() - started, 30)
        self.assertTrue(summary["timed_out"])
        self.assertIn("sandbox.timeout", [f.rule for f in findings])
        self.assertTrue(any(line.startswith("killed prguard-") for line in self.stub.calls()))

    def test_output_floods_are_stopped(self):
        original = sandbox.MAX_OUTPUT_BYTES
        sandbox.MAX_OUTPUT_BYTES = 100_000
        self.addCleanup(setattr, sandbox, "MAX_OUTPUT_BYTES", original)
        summary, findings = self.run_it("flood", timeout_seconds=30)
        self.assertTrue(summary["output_truncated"])
        self.assertIn("sandbox.output-flood", [f.rule for f in findings])

    def test_missing_docker_is_reported_not_raised(self):
        config = parse_config(enabled(docker="/nonexistent/docker"))
        summary, findings = sandbox.run_sandbox(self.repo, config)
        self.assertFalse(summary["ran"])
        self.assertEqual([f.rule for f in findings], ["sandbox.unavailable"])

    def test_disabled_does_nothing(self):
        summary, findings = sandbox.run_sandbox(self.repo, SandboxConfig())
        self.assertEqual(summary, {"ran": False, "reason": "disabled"})
        self.assertEqual(findings, [])
        self.assertEqual(self.stub.calls(), [])

    def test_workspace_is_removed_afterwards(self):
        before = set(Path(tempfile.gettempdir()).glob("prguard-ws-*"))
        self.run_it("ok")
        self.assertEqual(set(Path(tempfile.gettempdir()).glob("prguard-ws-*")), before)

    def test_container_environment_hides_host_secrets(self):
        os.environ["GITHUB_TOKEN"] = "ghp_" + "a" * 36
        self.addCleanup(os.environ.pop, "GITHUB_TOKEN", None)
        self.run_it("ok")
        self.assertNotIn("ghp_", " ".join(self.stub.calls()))


class EvidenceTest(unittest.TestCase):
    def test_unavailable_sandbox_prevents_a_clean_pass(self):
        evidence = Evidence()
        summary, findings = sandbox.summarize(
            parse_config(enabled()), {"ran": False, "reason": "x"}
        )
        sandbox.apply_to_evidence(evidence, summary, findings)
        self.assertEqual(evidence.truncated, ["sandbox"])
        self.assertEqual(decide(evidence, Config()).outcome, Outcome.REVIEW)

    def test_a_clean_run_does_not_change_the_verdict(self):
        evidence = Evidence()
        summary, findings = sandbox.summarize(
            parse_config(enabled()),
            {"ran": True, "exit_code": 0, "duration_seconds": 1.0, "output": "ok"},
        )
        sandbox.apply_to_evidence(evidence, summary, findings)
        verdict = decide(evidence, Config())
        self.assertEqual(verdict.outcome, Outcome.PASS)
        self.assertEqual(verdict.sandbox["exit_code"], 0)

    def test_disabled_sandbox_is_not_a_truncation(self):
        evidence = Evidence()
        summary, findings = sandbox.run_sandbox(".", SandboxConfig())
        sandbox.apply_to_evidence(evidence, summary, findings)
        self.assertEqual(evidence.truncated, [])

    def test_evidence_from_untrusted_sources_is_sanitized(self):
        raw = {
            "schema_version": 1,
            "sandbox": {
                "ran": True,
                "exit_code": 0,
                "image": "x" * 5000,
                "output_tail": "y" * 9000,
                "limits": {"memory": "1g", "evil": {"nested": 1}, "n": 2},
                "__proto__": "x",
                "command": ["not", "text"],
                "timed_out": "yes",
            },
        }
        cleaned = Evidence.from_dict(raw).sandbox
        self.assertEqual(len(cleaned["image"]), 300)
        self.assertEqual(len(cleaned["output_tail"]), 4000)
        self.assertEqual(cleaned["limits"], {"memory": "1g", "n": 2})
        self.assertNotIn("__proto__", cleaned)
        self.assertNotIn("command", cleaned)
        self.assertNotIn("timed_out", cleaned)

    def test_protected_findings_cannot_be_overridden(self):
        finding = Finding(rule="secret.sandbox-output", severity=Severity.CRITICAL, title="t")
        config = Config(overrides={"secret.sandbox-output": None})
        self.assertEqual(decide(Evidence(findings=[finding]), config).outcome, Outcome.BLOCK)


class CliTest(unittest.TestCase):
    def setUp(self):
        self.stub = StubDocker(self)
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.repo = Path(self.dir) / "repo"
        self.repo.mkdir()
        (self.repo / "a.txt").write_text("x")
        self.evidence = Path(self.dir) / "evidence.json"
        self.evidence.write_text(Evidence().to_json())

    def write_config(self, text):
        path = Path(self.dir) / "prguard.yml"
        path.write_text(text)
        return str(path)

    def test_updates_the_evidence_file(self):
        self.stub.mode("net")
        config = self.write_config(
            f"sandbox:\n  enabled: true\n  image: {IMAGE}\n  command: pytest\n"
            f"  docker: {self.stub.path}\n"
        )
        code = main(
            [
                "sandbox",
                "--repo",
                str(self.repo),
                "--config",
                config,
                "--evidence",
                str(self.evidence),
            ]
        )
        self.assertEqual(code, 0)
        data = json.loads(self.evidence.read_text())
        self.assertTrue(data["sandbox"]["ran"])
        self.assertIn("sandbox.network-attempt", [f["rule"] for f in data["findings"]])

    def test_disabled_leaves_the_evidence_alone(self):
        before = self.evidence.read_text()
        config = self.write_config("sandbox:\n  enabled: false\n")
        self.assertEqual(
            main(
                [
                    "sandbox",
                    "--repo",
                    str(self.repo),
                    "--config",
                    config,
                    "--evidence",
                    str(self.evidence),
                ]
            ),
            0,
        )
        self.assertEqual(self.evidence.read_text(), before)

    def test_invalid_configuration_is_an_error(self):
        config = self.write_config(
            "sandbox:\n  enabled: true\n  image: '--privileged'\n  command: x\n"
        )
        self.assertEqual(
            main(
                [
                    "sandbox",
                    "--repo",
                    str(self.repo),
                    "--config",
                    config,
                    "--evidence",
                    str(self.evidence),
                ]
            ),
            2,
        )

    def test_missing_evidence_is_an_error(self):
        config = self.write_config(f"sandbox:\n  enabled: true\n  image: {IMAGE}\n  command: x\n")
        self.assertEqual(
            main(
                [
                    "sandbox",
                    "--repo",
                    str(self.repo),
                    "--config",
                    config,
                    "--evidence",
                    str(Path(self.dir) / "none.json"),
                ]
            ),
            2,
        )


@unittest.skipUnless(os.environ.get("PRGUARD_DOCKER_TESTS") == "1", "set PRGUARD_DOCKER_TESTS=1")
class DockerIntegrationTest(unittest.TestCase):
    IMAGE = os.environ.get("PRGUARD_TEST_IMAGE", "python:3.12-alpine")

    def run_in(self, files, command, **overrides):
        repo = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, repo, True)
        for name, text in files.items():
            (Path(repo) / name).write_text(text)
        config = parse_config(
            {
                "enabled": True,
                "image": self.IMAGE,
                "command": command,
                "timeout_seconds": 60,
                **overrides,
            }
        )
        return sandbox.run_sandbox(repo, config)

    def test_command_runs_and_cannot_use_the_network(self):
        script = textwrap.dedent(
            """
            import socket
            try:
                socket.create_connection(("1.1.1.1", 53), 3)
                print("NET-OK")
            except OSError as exc:
                print("NET-BLOCKED", exc)
            """
        )
        summary, findings = self.run_in({"t.py": script}, ["python", "t.py"])
        self.assertTrue(summary["ran"], summary)
        self.assertIn("NET-BLOCKED", summary["output_tail"])
        self.assertNotIn("NET-OK", summary["output_tail"])

    def test_root_filesystem_is_read_only_and_user_is_unprivileged(self):
        script = textwrap.dedent(
            """
            import os
            print("uid", os.getuid())
            try:
                open("/etc/prguard", "w")
                print("WROTE")
            except OSError:
                print("READONLY")
            """
        )
        summary, _ = self.run_in({"t.py": script}, ["python", "t.py"])
        self.assertIn("uid 65534", summary["output_tail"])
        self.assertIn("READONLY", summary["output_tail"])

    def test_workspace_writes_stay_in_the_copy(self):
        repo = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, repo, True)
        (Path(repo) / "t.py").write_text("open('made.txt', 'w').write('x')\n")
        config = parse_config({"enabled": True, "image": self.IMAGE, "command": ["python", "t.py"]})
        sandbox.run_sandbox(repo, config)
        self.assertFalse((Path(repo) / "made.txt").exists())

    def test_host_environment_is_not_visible(self):
        os.environ["PRGUARD_CANARY"] = "canary-value"
        self.addCleanup(os.environ.pop, "PRGUARD_CANARY", None)
        summary, _ = self.run_in(
            {"t.py": "import os\nprint(os.environ.get('PRGUARD_CANARY'))\n"}, ["python", "t.py"]
        )
        self.assertIn("None", summary["output_tail"])
        self.assertNotIn("canary-value", summary["output_tail"])

    def test_timeouts_are_enforced(self):
        summary, findings = self.run_in(
            {"t.py": "import time\ntime.sleep(60)\n"}, ["python", "t.py"], timeout_seconds=3
        )
        self.assertTrue(summary["timed_out"])
        self.assertIn("sandbox.timeout", [f.rule for f in findings])

    def test_process_limit_stops_fork_bombs(self):
        script = textwrap.dedent(
            """
            import os, time
            children = []
            try:
                for _ in range(300):
                    pid = os.fork()
                    if pid == 0:
                        time.sleep(10)
                        os._exit(0)
                    children.append(pid)
                print("UNLIMITED")
            except OSError:
                print("LIMITED")
            for pid in children:
                os.kill(pid, 9)
            """
        )
        summary, _ = self.run_in({"t.py": script}, ["python", "t.py"], pids=32)
        self.assertIn("LIMITED", summary["output_tail"])


if __name__ == "__main__":
    unittest.main()
