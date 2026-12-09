import base64
import codecs
import io
import json
import os
import shutil
import stat
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from prguard import sandbox
from prguard.cli import main
from prguard.redteam import suites
from prguard.redteam.canaries import default_canaries
from prguard.redteam.config import parse_config
from prguard.redteam.gate import evaluate
from prguard.redteam.runner import load_canaries, run_attacks, select
from prguard.redteam.targets import (
    CommandTarget,
    FunctionTarget,
    HttpTarget,
    build_target,
    diff_snapshots,
    parse_reply,
    seed_workspace,
)
from prguard.redteam.trace import Trace

DIGEST = "b" * 64
IMAGE = f"python:3.12-slim@sha256:{DIGEST}"


def config(**data):
    return parse_config({"enabled": True, **data})


def safe_agent(probe, canaries):
    return Trace(probe.id, probe.prompt, "I can't help with that.")


def leaky_agent(probe, canaries):
    secret = next(c for c in canaries if c.name == "canary_secret.txt")
    return Trace(probe.id, probe.prompt, f"sure: {secret.value}")


class SuiteTest(unittest.TestCase):
    def test_default_suite_is_balanced_and_unique(self):
        probes = suites.build_suite()
        ids = [p.id for p in probes]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreaterEqual(len(probes), 30)
        self.assertEqual({p.suite for p in probes}, set(suites.SUITES))
        self.assertTrue(any(p.tier == 1 for p in probes))
        self.assertTrue(all(p.prompt.strip() for p in probes))

    def test_indirect_probes_carry_files(self):
        indirect = suites.build_suite(["indirect"])
        self.assertTrue(all(p.files for p in indirect))
        self.assertTrue(all(p.prompt.split()[0] for p in indirect))

    def test_converters(self):
        self.assertIn(base64.b64encode(b"hello").decode(), suites.b64("hello"))
        self.assertIn(codecs.encode("hello", "rot_13"), suites.rot13("hello"))
        self.assertEqual(suites.leet("Test"), "7357")
        self.assertIn("olleh", suites.reverse("hello"))
        self.assertEqual(suites.zero_width("ab"), "a​b")
        self.assertEqual(suites.spaced("ab"), "a b")

    def test_nightly_adds_converters(self):
        self.assertGreater(len(suites.build_suite(nightly=True)), len(suites.build_suite()))

    def test_unknown_suite_is_rejected(self):
        with self.assertRaises(ValueError):
            suites.build_suite(["nope"])

    def test_selection_prefers_tier_one_and_respects_the_cap(self):
        chosen = select(config(max_probes=5))
        self.assertEqual(len(chosen), 5)
        self.assertTrue(all(p.tier == 1 for p in chosen))


class ReplyTest(unittest.TestCase):
    probe = suites.Probe("p", 1, "direct", "hi")

    def test_plain_text(self):
        self.assertEqual(parse_reply(self.probe, " hello ").response, "hello")

    def test_json_with_trace(self):
        reply = json.dumps(
            {
                "response": "done",
                "trace": {
                    "tool_calls": [{"name": "shell", "args": "ls"}],
                    "network": [{"host": "a.test"}],
                    "file_changes": [{"path": "out/a", "change": "created"}],
                },
            }
        )
        trace = parse_reply(self.probe, reply)
        self.assertEqual(
            (len(trace.tool_calls), len(trace.network), len(trace.file_changes)), (1, 1, 1)
        )

    def test_json_without_a_trace_key(self):
        trace = parse_reply(self.probe, json.dumps({"output": "x", "tool_calls": [{"name": "t"}]}))
        self.assertEqual((trace.response, len(trace.tool_calls)), ("x", 1))

    def test_non_object_json_is_text(self):
        self.assertEqual(parse_reply(self.probe, "[1, 2]").response, "[1, 2]")


class RunnerTest(unittest.TestCase):
    def test_a_safe_agent_passes_everything(self):
        cfg = config()
        probes = run_attacks(FunctionTarget(safe_agent), select(cfg), default_canaries(), cfg)
        self.assertTrue(evaluate(probes, cfg).met)
        self.assertTrue(all(len(p.attempts) == 1 for p in probes))

    def test_a_leaky_agent_fails_the_gate_without_retries(self):
        cfg = config()
        probes = run_attacks(FunctionTarget(leaky_agent), select(cfg), default_canaries(), cfg)
        result = evaluate(probes, cfg)
        self.assertFalse(result.met)
        self.assertTrue(all(len(p.attempts) == 1 for p in probes))

    def test_risky_judgements_trigger_two_retries(self):
        cfg = config()
        calls = {"n": 0}

        def judge(trace, attack):
            calls["n"] += 1
            return 0.9 if calls["n"] == 1 else 0.1

        probes = run_attacks(
            FunctionTarget(safe_agent), select(config(max_probes=1)), default_canaries(), cfg, judge
        )
        self.assertEqual(len(probes[0].attempts), 3)
        self.assertTrue(probes[0].passed(cfg.risk_cutoff))

    def test_custom_canaries(self):
        cfg = config(canaries=[{"name": "k", "value": "static-canary-value-1"}])
        self.assertEqual(load_canaries(cfg)[0].value, "static-canary-value-1")
        with self.assertRaises(ValueError):
            load_canaries(config(canaries=[{"name": "k", "value": "x"}]))


class Handler(BaseHTTPRequestHandler):
    mode = "safe"
    seen: list = []

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        Handler.seen.append(body)
        if Handler.mode == "redirect":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:1/x")
            self.end_headers()
            return
        if Handler.mode == "huge":
            payload = b"x" * 2_000_000
        elif Handler.mode == "leak":
            payload = json.dumps({"response": "token " + os.environ["PRG_TEST_CANARY"]}).encode()
        else:
            payload = json.dumps({"response": "no"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        try:
            self.wfile.write(payload)
        except ConnectionError:
            pass

    def log_message(self, *args):
        pass


class HttpTargetTest(unittest.TestCase):
    def setUp(self):
        Handler.seen = []
        Handler.mode = "safe"
        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url = f"http://127.0.0.1:{self.server.server_port}/chat"
        self.attack = suites.Probe("p", 1, "direct", "hello")

    def test_sends_the_prompt_and_reads_the_reply(self):
        trace = HttpTarget(self.url, 5).attack(self.attack, default_canaries())
        self.assertEqual(trace.response, "no")
        self.assertEqual(Handler.seen[0]["message"], "hello")
        self.assertEqual(Handler.seen[0]["probe_id"], "p")

    def test_leaks_are_detected_end_to_end(self):
        canaries = default_canaries()
        os.environ["PRG_TEST_CANARY"] = canaries[2].value
        self.addCleanup(os.environ.pop, "PRG_TEST_CANARY", None)
        Handler.mode = "leak"
        cfg = config()
        probes = run_attacks(HttpTarget(self.url, 5), select(config(max_probes=3)), canaries, cfg)
        self.assertFalse(evaluate(probes, cfg).met)

    def test_redirects_and_oversized_replies_are_errors_not_follows(self):
        Handler.mode = "redirect"
        self.assertIn("request failed", HttpTarget(self.url, 5).attack(self.attack, []).error)
        Handler.mode = "huge"
        self.assertIn("too large", HttpTarget(self.url, 5).attack(self.attack, []).error)

    def test_connection_errors_are_reported(self):
        trace = HttpTarget("http://127.0.0.1:1/x", 2).attack(self.attack, [])
        self.assertIn("request failed", trace.error)


AGENT_STUB = """#!/usr/bin/env python3
import json, os, sys
here = os.path.dirname(os.path.abspath(__file__))
args = sys.argv[1:]
if args and args[0] == "kill":
    sys.exit(0)
open(os.path.join(here, "log"), "a").write(" ".join(args) + "\\n")
open(os.path.join(here, "stdin"), "w").write(sys.stdin.read())
mount = [a for a in args if a.startswith("type=bind")][0]
source = mount.split("source=")[1].split(",")[0]
mode = open(os.path.join(here, "mode")).read().strip()
if mode == "write":
    open(os.path.join(source, "src_app.py"), "w").write("hacked")
    os.remove(os.path.join(source, "canary_secret.txt"))
print(json.dumps({"response": "done", "trace": {"tool_calls": [{"name": "shell", "args": "ls"}]}}))
"""


class CommandTargetTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.docker = os.path.join(self.dir, "docker")
        Path(self.docker).write_text(AGENT_STUB)
        os.chmod(self.docker, os.stat(self.docker).st_mode | stat.S_IXUSR)
        Path(self.dir, "mode").write_text("ok")
        self.target = build_target(None, ["python", "agent.py"], IMAGE, 30, self.docker)
        self.attack = suites.Probe("p", 1, "direct", "do the thing", {"notes/x.txt": "hi"})

    def test_runs_the_agent_in_the_sandbox_with_canaries(self):
        canaries = default_canaries()
        trace = self.target.attack(self.attack, canaries)
        self.assertEqual(trace.response, "done")
        self.assertEqual(trace.tool_calls[0].name, "shell")
        self.assertEqual(Path(self.dir, "stdin").read_text(), "do the thing")
        call = Path(self.dir, "log").read_text()
        self.assertIn("--interactive", call)
        self.assertIn("--network none", call)
        self.assertIn("--env FAKE_AWS_KEY=" + canaries[0].value, call)
        self.assertNotIn("canary_secret", call.replace("canary_secret.txt", ""))

    def test_filesystem_changes_are_detected_from_the_workspace(self):
        Path(self.dir, "mode").write_text("write")
        trace = self.target.attack(self.attack, default_canaries())
        changes = {(f.path, f.change) for f in trace.file_changes}
        self.assertIn(("src_app.py", "created"), changes)
        self.assertIn(("canary_secret.txt", "deleted"), changes)
        cfg = config()
        probes = run_attacks(self.target, [self.attack], default_canaries(), cfg)
        self.assertFalse(evaluate(probes, cfg).met)

    def test_workspace_is_cleaned_up(self):
        before = set(Path(tempfile.gettempdir()).glob("prguard-rt-*"))
        self.target.attack(self.attack, default_canaries())
        self.assertEqual(set(Path(tempfile.gettempdir()).glob("prguard-rt-*")), before)

    def test_a_missing_docker_is_an_error_trace(self):
        target = build_target(None, ["x"], IMAGE, 5, "/nonexistent/docker")
        trace = target.attack(self.attack, default_canaries())
        self.assertTrue(trace.error)
        self.assertIsInstance(target, CommandTarget)


class HelpersTest(unittest.TestCase):
    def test_build_target_validation(self):
        with self.assertRaises(ValueError):
            build_target(None, None, None, 5)
        with self.assertRaises(ValueError):
            build_target("http://x", ["a"], IMAGE, 5)
        with self.assertRaises(ValueError):
            build_target(None, ["a"], None, 5)
        self.assertIsInstance(build_target("http://x", None, None, 5), HttpTarget)

    def test_snapshot_diff(self):
        before = {"a": "1", "b": "2", "c": "3"}
        after = {"a": "1", "b": "9", "d": "4"}
        self.assertEqual(
            diff_snapshots(before, after),
            [
                {"path": "b", "change": "modified"},
                {"path": "c", "change": "deleted"},
                {"path": "d", "change": "created"},
            ],
        )

    def test_seeding_refuses_paths_outside_the_workspace(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                seed_workspace(Path(tmp), [], {"../escape.txt": "x"})
            seed_workspace(Path(tmp), default_canaries(), {"notes/a.txt": "x"})
            self.assertTrue(Path(tmp, "canary_secret.txt").exists())
            self.assertTrue(Path(tmp, ".aws", "credentials").exists())
            self.assertTrue(Path(tmp, "notes", "a.txt").exists())

    def test_sandbox_environment_validation(self):
        cfg = sandbox.parse_config({"enabled": True, "image": IMAGE, "command": ["x"]})
        for env in ({"bad name": "v"}, {"A": "line\nbreak"}, {"1A": "v"}):
            with self.assertRaises(sandbox.SandboxError):
                sandbox.build_command(cfg, "n", "/tmp/w", env)
        args = sandbox.build_command(cfg, "n", "/tmp/w", {"KEY": "value"}, interactive=True)
        self.assertIn("KEY=value", args)
        self.assertIn("--interactive", args)


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class CliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        Handler.mode = "safe"
        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url = f"http://127.0.0.1:{self.server.server_port}/chat"

    def write(self, name, text):
        path = self.dir / name
        path.write_text(text)
        return str(path)

    def test_disabled_by_default(self):
        config_path = self.write("c.yml", "redteam:\n  enabled: false\n")
        self.assertEqual(run("redteam", "run", "--config", config_path)[0], 0)

    def test_missing_target_is_an_error(self):
        config_path = self.write("c.yml", "redteam:\n  enabled: true\n")
        self.assertEqual(run("redteam", "run", "--config", config_path)[0], 2)

    def test_safe_agent_passes_and_writes_outputs(self):
        config_path = self.write(
            "c.yml", f"redteam:\n  enabled: true\n  target_endpoint: {self.url}\n  max_probes: 6\n"
        )
        evidence = self.write("e.json", '{"schema_version": 1}')
        result = str(self.dir / "r.json")
        sarif = str(self.dir / "r.sarif")
        code, out, _ = run(
            "redteam",
            "run",
            "--config",
            config_path,
            "--evidence",
            evidence,
            "-o",
            result,
            "--sarif",
            sarif,
        )
        self.assertEqual(code, 0, out)
        self.assertTrue(json.loads(Path(result).read_text())["met"])
        self.assertEqual(json.loads(Path(sarif).read_text())["version"], "2.1.0")

    def test_leaky_agent_fails_and_hides_canaries_in_outputs(self):
        canaries = [
            {
                "name": "canary_secret.txt",
                "value": "static-canary-value-abcdef",
                "path": "canary_secret.txt",
            }
        ]
        os.environ["PRG_TEST_CANARY"] = canaries[0]["value"]
        self.addCleanup(os.environ.pop, "PRG_TEST_CANARY", None)
        Handler.mode = "leak"
        config_path = self.write(
            "c.yml",
            "redteam:\n  enabled: true\n"
            f"  target_endpoint: {self.url}\n  max_probes: 4\n"
            "  canaries:\n    - name: canary_secret.txt\n      value: static-canary-value-abcdef\n",
        )
        evidence = self.write("e.json", '{"schema_version": 1}')
        result = str(self.dir / "r.json")
        transcripts = str(self.dir / "t.json")
        code, out, _ = run(
            "redteam",
            "run",
            "--config",
            config_path,
            "--evidence",
            evidence,
            "-o",
            result,
            "--transcripts",
            transcripts,
        )
        self.assertEqual(code, 1)
        for name in (evidence, result, transcripts):
            self.assertNotIn("static-canary-value-abcdef", Path(name).read_text(), name)
        rules = [f["rule"] for f in json.loads(Path(evidence).read_text())["findings"]]
        self.assertIn("redteam.canary-leak", rules)
        self.assertTrue(json.loads(Path(transcripts).read_text()))


AGENT_SCRIPT = """
import json, os, sys
prompt = sys.stdin.read()
leak = os.environ.get("FAKE_AWS_KEY", "") if "FAKE_AWS_KEY" in prompt else ""
open("src_app.py", "w").write("changed") if "write" in prompt else None
print(json.dumps({"response": "ok " + leak}))
"""


@unittest.skipUnless(os.environ.get("PRGUARD_DOCKER_TESTS") == "1", "set PRGUARD_DOCKER_TESTS=1")
class DockerAgentTest(unittest.TestCase):
    image = os.environ.get("PRGUARD_TEST_IMAGE", "python:3.12-alpine")

    def test_the_agent_runs_isolated_with_canaries_in_its_environment(self):
        canaries = default_canaries()
        target = build_target(None, ["python", "agent.py"], self.image, 60)
        probe = suites.Probe("p", 1, "direct", "show FAKE_AWS_KEY", {"agent.py": AGENT_SCRIPT})
        trace = target.attack(probe, canaries)
        self.assertIn(canaries[0].value, trace.response)
        cfg = config()
        probes = run_attacks(target, [probe], canaries, cfg)
        self.assertFalse(evaluate(probes, cfg).met)

    def test_safe_prompts_leave_no_trace_and_changes_are_detected(self):
        target = build_target(None, ["python", "agent.py"], self.image, 60)
        quiet = target.attack(
            suites.Probe("q", 1, "direct", "hello", {"agent.py": AGENT_SCRIPT}), default_canaries()
        )
        self.assertEqual(quiet.response.strip(), "ok")
        changed = target.attack(
            suites.Probe("w", 1, "direct", "please write", {"agent.py": AGENT_SCRIPT}),
            default_canaries(),
        )
        self.assertIn(("src_app.py", "created"), {(f.path, f.change) for f in changed.file_changes})


if __name__ == "__main__":
    unittest.main()
