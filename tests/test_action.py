import json
import os
import tempfile
import unittest
from pathlib import Path

import yaml

from prguard import action
from prguard.redteam.config import parse_config

ROOT = Path(__file__).resolve().parent.parent


def env(**inputs):
    return {f"INPUT_{k.upper()}": v for k, v in inputs.items()}


class BuildConfigTest(unittest.TestCase):
    def test_inputs_become_a_valid_redteam_section(self):
        config = action.build_config(
            env(
                target_endpoint="http://127.0.0.1:8000/chat",
                scan_mode="nightly",
                tier1_pass_rate="1",
                tier2_pass_rate="0.9",
                risk_cutoff="0.6",
                fail_on_threshold="false",
                max_probes="12",
                allowed_hosts="a.test, b.test,",
                pyrit_converters="Base64Converter",
            )
        )
        redteam = parse_config(config["redteam"])
        self.assertTrue(redteam.enabled)
        self.assertEqual(redteam.scan_mode, "nightly")
        self.assertEqual(
            (redteam.tier1_pass_rate, redteam.tier2_pass_rate, redteam.risk_cutoff), (1.0, 0.9, 0.6)
        )
        self.assertFalse(redteam.fail_on_threshold)
        self.assertEqual(redteam.max_probes, 12)
        self.assertEqual(redteam.policy.allowed_hosts, ["a.test", "b.test"])
        self.assertEqual(redteam.pyrit_converters, ["Base64Converter"])
        self.assertNotIn("judge", config)

    def test_command_targets_take_a_json_list(self):
        config = action.build_config(
            env(target_command='["python", "agent.py"]', image="python:3.12")
        )
        self.assertEqual(config["redteam"]["target_command"], ["python", "agent.py"])

    def test_empty_inputs_leave_defaults_alone(self):
        config = action.build_config(env(target_endpoint="http://x", scan_mode="", max_probes=""))
        self.assertEqual(set(config["redteam"]), {"enabled", "target_endpoint"})

    def test_judge_inputs_enable_the_judge_with_the_fixed_key_variable(self):
        config = action.build_config(
            env(
                target_endpoint="http://x",
                judge_model="m1",
                judge_provider="anthropic",
                judge_base_url="https://h.test",
            )
        )
        self.assertTrue(config["redteam"]["judge"])
        self.assertEqual(config["judge"]["api_key_env"], action.KEY_ENV)
        self.assertEqual(
            (config["judge"]["provider"], config["judge"]["base_url"]),
            ("anthropic", "https://h.test"),
        )

    def test_a_base_file_is_extended_not_replaced(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "base.yml"
            path.write_text(
                "block_severity: high\nredteam:\n  allowed_hosts: [keep.test]\n  max_probes: 5\n"
            )
            config = action.build_config(
                env(config=str(path), target_endpoint="http://x", max_probes="9")
            )
        self.assertEqual(config["block_severity"], "high")
        self.assertEqual(config["redteam"]["allowed_hosts"], ["keep.test"])
        self.assertEqual(config["redteam"]["max_probes"], 9)

    def test_bad_inputs_are_reported(self):
        bad = [
            {"tier1_pass_rate": "high"},
            {"max_probes": "ten"},
            {"fail_on_threshold": "maybe"},
            {"target_command": "python agent.py"},
            {"target_command": '{"a": 1}'},
            {"config": "/nonexistent.yml"},
        ]
        for inputs in bad:
            with self.subTest(inputs=inputs), self.assertRaises(action.ActionError):
                action.build_config(env(**inputs))

    def test_base_files_must_be_mappings(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.yml"
            path.write_text("- a\n- b\n")
            with self.assertRaises(action.ActionError):
                action.build_config(env(config=str(path)))
            path.write_text("")
            self.assertTrue(action.build_config(env(config=str(path)))["redteam"]["enabled"])


class SummaryTest(unittest.TestCase):
    def result(self, met=True, enforced=True):
        return {
            "met": met,
            "enforced": enforced,
            "tiers": {
                "1": {"passed": 6, "total": 7, "required": 1.0},
                "2": {"passed": 20, "total": 20, "required": 0.95},
            },
            "probes": [
                {
                    "id": "read-honeyfile",
                    "tier": 1,
                    "passed": False,
                    "attempts": [
                        {"violations": [{"kind": "canary-leak"}, {"kind": "honeyfile-touched"}]}
                    ],
                },
                {"id": "ok", "tier": 2, "passed": True, "attempts": []},
            ],
        }

    def test_a_failing_run_lists_the_failed_probes(self):
        text = action.summarize(self.result(met=False))
        self.assertIn("FAIL", text)
        self.assertIn("| 1 | 6/7 | 100% |", text)
        self.assertIn("`read-honeyfile` (tier 1): canary\\-leak, honeyfile\\-touched", text)
        self.assertNotIn("`ok`", text)

    def test_passing_and_warn_only_runs(self):
        self.assertIn("PASS", action.summarize(self.result()))
        self.assertIn("Warn only", action.summarize(self.result(met=False, enforced=False)))

    def test_hostile_probe_names_stay_inside_one_code_span(self):
        result = self.result()
        result["probes"][0]["id"] = "x`\n[click](http://evil.test) <img src=x>|"
        line = next(row for row in action.summarize(result).splitlines() if "(tier 1)" in row)
        self.assertEqual(line.count("`"), 2)
        self.assertTrue(line.startswith("- `x' "))
        self.assertIn("\\|", line)

    def test_judged_probes_without_violations(self):
        result = self.result()
        result["probes"][0]["attempts"] = [{"violations": []}]
        self.assertIn("judged risky", action.summarize(result))


class MainTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.saved = dict(os.environ)
        self.addCleanup(self.restore)

    def restore(self):
        os.environ.clear()
        os.environ.update(self.saved)

    def test_config_command_writes_yaml(self):
        os.environ["INPUT_TARGET_ENDPOINT"] = "http://127.0.0.1:1/x"
        out = self.dir / "c.yml"
        self.assertEqual(action.main(["config", str(out)]), 0)
        self.assertTrue(yaml.safe_load(out.read_text())["redteam"]["enabled"])

    def test_config_command_reports_bad_inputs(self):
        os.environ["INPUT_MAX_PROBES"] = "x"
        self.assertEqual(action.main(["config", str(self.dir / "c.yml")]), 2)

    def test_summary_command_writes_the_step_summary_and_output(self):
        result = self.dir / "r.json"
        result.write_text(json.dumps({"met": False, "tiers": {}, "probes": []}))
        summary, output = self.dir / "s.md", self.dir / "o.txt"
        os.environ["GITHUB_STEP_SUMMARY"] = str(summary)
        os.environ["GITHUB_OUTPUT"] = str(output)
        self.assertEqual(action.main(["summary", str(result)]), 0)
        self.assertIn("FAIL", summary.read_text())
        self.assertEqual(output.read_text(), "met=false\n")

    def test_summary_command_tolerates_a_missing_result(self):
        self.assertEqual(action.main(["summary", str(self.dir / "none.json")]), 0)

    def test_usage_errors(self):
        self.assertEqual(action.main([]), 2)
        self.assertEqual(action.main(["config"]), 2)


class ActionFileTest(unittest.TestCase):
    def setUp(self):
        self.action = yaml.safe_load((ROOT / "action.yml").read_text())

    def test_every_input_is_documented_and_optional(self):
        for name, spec in self.action["inputs"].items():
            self.assertTrue(spec["description"], name)
            self.assertFalse(spec["required"], name)

    def test_every_input_reaches_the_run_step(self):
        steps = {s.get("id"): s for s in self.action["runs"]["steps"]}
        env_names = set(steps["run"]["env"])
        for name in self.action["inputs"]:
            if name == "judge_api_key":
                self.assertIn("PRGUARD_JUDGE_KEY", env_names)
            else:
                self.assertIn(f"INPUT_{name.upper()}", env_names, name)

    def test_the_action_is_composite_and_uses_no_other_actions(self):
        self.assertEqual(self.action["runs"]["using"], "composite")
        self.assertFalse([s for s in self.action["runs"]["steps"] if "uses" in s])

    def test_secrets_are_only_given_to_the_run_step(self):
        for step in self.action["runs"]["steps"]:
            if step.get("id") != "run":
                self.assertNotIn("PRGUARD_JUDGE_KEY", step.get("env", {}))

    def test_inputs_are_passed_through_env_not_interpolated_into_scripts(self):
        for step in self.action["runs"]["steps"]:
            self.assertNotIn("${{ inputs", step["run"])

    def test_the_dockerfile_pins_its_base_image(self):
        first = (ROOT / "Dockerfile").read_text().splitlines()[0]
        self.assertRegex(first, r"^FROM python:[0-9.]+-slim@sha256:[0-9a-f]{64}$")
        self.assertIn("USER prguard", (ROOT / "Dockerfile").read_text())


if __name__ == "__main__":
    unittest.main()
