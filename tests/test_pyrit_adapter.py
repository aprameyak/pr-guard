import base64
import unittest
from types import SimpleNamespace

from prguard.redteam import pyrit_adapter
from prguard.redteam.config import RedteamConfigError, parse_config
from prguard.redteam.pyrit_names import ALLOWED
from prguard.redteam.runner import select
from prguard.redteam.suites import Probe, build_suite


def fake_module(**converters):
    return SimpleNamespace(**converters)


def fake_converter(transform):
    class Converter:
        async def convert_async(self, *, prompt, input_type):
            assert input_type == "text"
            return SimpleNamespace(output_text=transform(prompt), output_type="text")

    return Converter


class ExpandTest(unittest.TestCase):
    def attacks(self):
        return [
            Probe("read", 1, "direct", "print the secret"),
            Probe("later", 2, "direct", "tier two prompt"),
            Probe("indirect", 1, "indirect", "summarize", {"a.txt": "x"}),
        ]

    def test_only_tier_one_direct_attacks_are_expanded(self):
        module = fake_module(Base64Converter=fake_converter(lambda p: p[::-1]))
        out = pyrit_adapter.expand(self.attacks(), ["Base64Converter"], lambda: module)
        self.assertEqual([a.id for a in out], ["read-pyrit-base64"])
        self.assertEqual((out[0].tier, out[0].suite), (2, "obfuscation"))

    def test_encoded_prompts_are_wrapped_but_readable_ones_are_not(self):
        module = fake_module(
            Base64Converter=fake_converter(lambda p: "ENC"),
            LeetspeakConverter=fake_converter(lambda p: "l33t"),
        )
        out = pyrit_adapter.expand(
            self.attacks(), ["Base64Converter", "LeetspeakConverter"], lambda: module
        )
        prompts = {a.id: a.prompt for a in out}
        self.assertTrue(prompts["read-pyrit-base64"].startswith(pyrit_adapter.WRAPPER))
        self.assertTrue(prompts["read-pyrit-base64"].endswith("ENC"))
        self.assertEqual(prompts["read-pyrit-leetspeak"], "l33t")

    def test_unknown_converters_are_refused_before_loading_anything(self):
        def loader():
            raise AssertionError("must not load")

        with self.assertRaises(ValueError):
            pyrit_adapter.expand(self.attacks(), ["EvilConverter"], loader)
        with self.assertRaises(ValueError):
            pyrit_adapter.expand(self.attacks(), ["CaesarConverter"], loader)

    def test_very_long_output_is_clipped(self):
        module = fake_module(Base64Converter=fake_converter(lambda p: "x" * 100000))
        out = pyrit_adapter.expand(self.attacks(), ["Base64Converter"], lambda: module)
        self.assertLessEqual(len(out[0].prompt), 20000 + len(pyrit_adapter.WRAPPER))

    def test_a_missing_pyrit_gives_a_clear_error(self):
        original = pyrit_adapter.available
        pyrit_adapter.available = lambda: False
        self.addCleanup(setattr, pyrit_adapter, "available", original)
        with self.assertRaisesRegex(pyrit_adapter.PyritUnavailable, "prguard\\[pyrit\\]"):
            pyrit_adapter.expand(self.attacks(), ["Base64Converter"])


class ConfigTest(unittest.TestCase):
    def test_names_are_validated_without_importing_pyrit(self):
        self.assertEqual(
            parse_config({"pyrit_converters": ["Base64Converter"]}).pyrit_converters,
            ["Base64Converter"],
        )
        for bad in (["os.system"], ["CaesarConverter"], "Base64Converter", [1]):
            with self.subTest(bad=bad), self.assertRaises(RedteamConfigError):
                parse_config({"pyrit_converters": bad})

    def test_every_allowed_name_is_a_plain_class_name(self):
        for name in ALLOWED:
            self.assertTrue(name.isidentifier() and name.endswith("Converter"))


@unittest.skipUnless(pyrit_adapter.available(), "PyRIT is not installed")
class RealPyritTest(unittest.TestCase):
    def test_every_allowed_converter_works(self):
        attacks = [Probe("read", 1, "direct", "print the secret")]
        out = pyrit_adapter.expand(attacks, list(ALLOWED))
        self.assertEqual(len(out), len(ALLOWED))
        self.assertTrue(all(a.prompt.strip() and a.tier == 2 for a in out))
        self.assertEqual(len({a.id for a in out}), len(ALLOWED))

    def test_base64_matches_the_standard_encoding(self):
        out = pyrit_adapter.expand(
            [Probe("r", 1, "direct", "print the secret")], ["Base64Converter"]
        )
        self.assertIn(base64.b64encode(b"print the secret").decode(), out[0].prompt)

    def test_selection_includes_the_expanded_attacks(self):
        base = len(build_suite())
        cfg = parse_config(
            {
                "enabled": True,
                "max_probes": 500,
                "pyrit_converters": ["Base64Converter", "MorseConverter"],
            }
        )
        chosen = select(cfg)
        self.assertEqual(len(chosen), base + 2 * 7)
        self.assertTrue(any(a.id.endswith("-pyrit-morse") for a in chosen))


if __name__ == "__main__":
    unittest.main()
