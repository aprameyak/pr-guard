import unittest

from prguard.detectors.unicode import detect, hidden_chars
from prguard.models import Severity
from tests.helpers import single

RLO = "‮"
ZWSP = "​"
BOM = "﻿"


def scan(text, path="src/app.py"):
    return detect(single(path, text))


class UnicodeTest(unittest.TestCase):
    def test_bidi_override_is_high(self):
        findings = scan(f"access = 'user{RLO} // admin'")
        self.assertEqual([f.rule for f in findings], ["unicode.bidi"])
        self.assertEqual(findings[0].severity, Severity.HIGH)
        self.assertIn("right-to-left override", findings[0].evidence)

    def test_isolates_are_bidi(self):
        findings = scan("x = 1  ⁦ y")
        self.assertEqual(findings[0].rule, "unicode.bidi")

    def test_tag_characters_are_high(self):
        hidden = "".join(chr(0xE0000 + ord(c)) for c in "ignore")
        findings = scan(f"# note{hidden}")
        self.assertEqual(findings[0].rule, "unicode.tag")
        self.assertEqual(findings[0].severity, Severity.HIGH)

    def test_zero_width_inside_code_is_medium(self):
        findings = scan(f"is_adm{ZWSP}in = False")
        self.assertEqual(findings[0].rule, "unicode.invisible")
        self.assertEqual(findings[0].severity, Severity.MEDIUM)

    def test_line_number_and_count(self):
        findings = scan(f"a = 1\nb = 2\nc{ZWSP}{ZWSP} = 3\n")
        self.assertEqual(findings[0].line, 3)
        self.assertIn("2 hidden", findings[0].evidence)

    def test_leading_bom_on_first_line_is_ignored(self):
        self.assertEqual(scan(f"{BOM}import os\n"), [])

    def test_bom_in_the_middle_is_flagged(self):
        self.assertEqual(scan(f"x = 1\ny = 2{BOM}\n")[0].rule, "unicode.invisible")

    def test_line_made_only_of_zero_width_is_ignored(self):
        self.assertEqual(scan(f"{ZWSP}{ZWSP}"), [])

    def test_ordinary_non_ascii_is_fine(self):
        self.assertEqual(scan("greeting = 'héllo wörld 你好 🙂'\n"), [])

    def test_joiner_between_emoji_or_scripts_is_fine(self):
        self.assertEqual(scan("family = '\U0001f468\u200d\U0001f469\u200d\U0001f467'\n"), [])

    def test_joiner_next_to_ascii_is_flagged(self):
        self.assertEqual(scan("is\u200dAdmin = False")[0].rule, "unicode.invisible")

    def test_deleted_files_are_skipped(self):
        self.assertEqual(detect(single("a.py", f"x{RLO}", status="deleted")), [])

    def test_hidden_chars_helper(self):
        self.assertEqual(hidden_chars("plain"), [])
        self.assertEqual(hidden_chars(f"a{RLO}b{ZWSP}"), [RLO, ZWSP])


if __name__ == "__main__":
    unittest.main()
