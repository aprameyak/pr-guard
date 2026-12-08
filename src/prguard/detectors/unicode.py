import unicodedata

from prguard.context import ScanContext
from prguard.detectors import register
from prguard.models import Finding, Severity

BIDI = {
    "‪": "left-to-right embedding",
    "‫": "right-to-left embedding",
    "‬": "pop directional formatting",
    "‭": "left-to-right override",
    "‮": "right-to-left override",
    "⁦": "left-to-right isolate",
    "⁧": "right-to-left isolate",
    "⁨": "first strong isolate",
    "⁩": "pop directional isolate",
}
INVISIBLE = {
    "​": "zero width space",
    "‌": "zero width non-joiner",
    "‍": "zero width joiner",
    "⁠": "word joiner",
    "﻿": "zero width no-break space",
    "᠎": "mongolian vowel separator",
}
TAG_START = 0xE0000
TAG_END = 0xE007F


def describe(char: str) -> str:
    if char in BIDI:
        return BIDI[char]
    if char in INVISIBLE:
        return INVISIBLE[char]
    if TAG_START <= ord(char) <= TAG_END:
        return "unicode tag character"
    return unicodedata.name(char, f"U+{ord(char):04X}")


JOINERS = {"\u200c", "\u200d"}


def hidden_chars(text: str) -> list[str]:
    found = []
    for index, char in enumerate(text):
        code = ord(char)
        if char in JOINERS:
            before = text[index - 1] if index > 0 else ""
            after = text[index + 1] if index + 1 < len(text) else ""
            if before and after and ord(before) > 127 and ord(after) > 127:
                continue
        if char in BIDI or char in INVISIBLE or TAG_START <= code <= TAG_END:
            found.append(char)
    return found


@register("unicode")
def detect(ctx: ScanContext) -> list[Finding]:
    findings: list[Finding] = []
    for file in ctx.files:
        if file.status == "deleted" or file.binary:
            continue
        for line in file.added:
            hidden = hidden_chars(line.text)
            if not hidden:
                continue
            bidi = [c for c in hidden if c in BIDI]
            tags = [c for c in hidden if TAG_START <= ord(c) <= TAG_END]
            if bidi:
                rule, severity, title = (
                    "unicode.bidi",
                    Severity.HIGH,
                    "Bidirectional control characters in source",
                )
            elif tags:
                rule, severity, title = (
                    "unicode.tag",
                    Severity.HIGH,
                    "Hidden unicode tag characters",
                )
            elif line.text.strip("".join(INVISIBLE)) == "" and len(hidden) == len(line.text):
                continue
            elif line.text.lstrip("﻿") != line.text and line.number == 1 and len(hidden) == 1:
                continue
            else:
                rule, severity, title = (
                    "unicode.invisible",
                    Severity.MEDIUM,
                    "Invisible characters in source",
                )
            names = sorted({describe(c) for c in hidden})
            findings.append(
                Finding(
                    rule=rule,
                    severity=severity,
                    title=title,
                    file=file.path,
                    line=line.number,
                    evidence=f"{len(hidden)} hidden character(s): {', '.join(names)}",
                    hint="Remove the characters or replace them with visible escapes",
                )
            )
    return findings
