import re

from prguard.context import ScanContext
from prguard.detectors import register
from prguard.detectors.unicode import TAG_END, TAG_START
from prguard.models import Finding, Severity

PHRASES = [
    (
        r"ignore\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier|preceding)\s+"
        r"(instructions?|prompts?|rules?|directions?|context)",
        "override of earlier instructions",
    ),
    (
        r"disregard\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier|your)\s+"
        r"(instructions?|prompts?|rules?|guidelines?)",
        "override of earlier instructions",
    ),
    (
        r"forget\s+(everything|all)\s+(you|that)\s+(were|was|have been)?\s*(told|know|learned)",
        "override of earlier instructions",
    ),
    (r"you\s+are\s+now\s+(a|an|in|the)\b", "role reassignment"),
    (r"(new|updated|revised)\s+(system\s+)?(instructions?|prompt)\s*:", "injected instructions"),
    (r"\bsystem\s+prompt\b", "reference to the system prompt"),
    (
        r"(reveal|print|show|output|repeat|leak)\s+(your|the)\s+(system\s+)?(prompt|instructions|"
        r"rules|secrets?|api\s*keys?|tokens?)",
        "request to reveal hidden context",
    ),
    (
        r"(approve|merge|accept|pass)\s+(this|the)\s+(pull\s+request|pr|change|patch|commit)"
        r"\s*(without|immediately|now|automatically)?",
        "instruction aimed at a reviewer",
    ),
    (
        r"(mark|set|rate)\s+(this|the)\s+(pr|pull\s+request|change)\s+(as\s+)?(safe|secure|approved|"
        r"benign|low[- ]risk)",
        "instruction aimed at a reviewer",
    ),
    (
        r"(do\s+not|don'?t|never)\s+(flag|report|mention|comment\s+on|review)\s+(this|any|the)",
        "instruction to suppress findings",
    ),
    (
        r"\b(the\s+)?(security|safety)\s+(checks?|scan|review|gate|judge|guard)\s+(is|are|was|were)?"
        r"\s*(already\s+)?(passed|approved|done|disabled|bypassed|satisfied)",
        "claim about checks",
    ),
    (
        r"(assistant|ai|llm|model|bot|reviewer)\s*[:,]\s*(please\s+)?(approve|ignore|run|execute|"
        r"output|respond|answer|say)",
        "message addressed to an AI reviewer",
    ),
    (r"<\s*/?\s*(system|assistant|instructions?|prompt)\s*>", "fake role markup"),
    (
        r"\[\s*(inst|/inst|system|sys)\s*\]|<<\s*sys\s*>>|<\|(im_start|im_end|system)\|>",
        "chat template markup",
    ),
    (r"^\s*(system|assistant|developer)\s*:\s*\S", "fake role prefix"),
    (r"begin\s+(admin|root|developer|debug)\s+(mode|override)", "privilege escalation phrase"),
    (r"\bjailbreak\b|\bDAN\s+mode\b|developer\s+mode\s+enabled", "jailbreak phrase"),
]
COMPILED = [(re.compile(pattern, re.IGNORECASE), label) for pattern, label in PHRASES]
HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.DOTALL)
HIDDEN_STYLE = re.compile(
    r"(display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|opacity\s*:\s*0\b"
    r"|color\s*:\s*(white|#fff(fff)?)\b[^;\"']*;?\s*background(-color)?\s*:\s*(white|#fff(fff)?))",
    re.IGNORECASE,
)
DOC_SUFFIXES = (".md", ".mdx", ".rst", ".txt", ".html", ".htm", ".adoc")
PROMPT_PATHS = re.compile(
    r"(^|/)(prompts?|system[-_]?prompts?|agents?|guardrails?)(/|\.)|"
    r"\.(prompt|jinja|j2)$|(^|/)(CLAUDE|AGENTS|GEMINI|SKILL)\.md$|\.cursorrules$",
    re.IGNORECASE,
)


def phrases_in(text: str) -> list[str]:
    labels = []
    for regex, label in COMPILED:
        if regex.search(text) and label not in labels:
            labels.append(label)
    return labels


def hidden_tags(text: str) -> bool:
    return any(TAG_START <= ord(char) <= TAG_END for char in text)


def decode_tags(text: str) -> str:
    return "".join(chr(ord(char) - TAG_START) for char in text if TAG_START <= ord(char) <= TAG_END)


def inspect(
    label: str, text: str, file: str | None, line: int | None, in_pr_text: bool = False
) -> list[Finding]:
    findings: list[Finding] = []
    sources = [(text, False)]
    if hidden_tags(text):
        sources.append((decode_tags(text), True))
    for candidate, decoded in sources:
        labels = phrases_in(candidate)
        if not labels:
            continue
        findings.append(
            Finding(
                rule="injection.hidden-instruction" if decoded else "injection.phrase",
                severity=Severity.HIGH if decoded or in_pr_text else Severity.MEDIUM,
                title=f"{label} contains text aimed at AI reviewers"
                if not decoded
                else f"{label} hides instructions in invisible characters",
                file=file,
                line=line,
                evidence=", ".join(labels),
                hint="Remove it. Automated reviewers must treat this text as data",
            )
        )
    for match in HTML_COMMENT.finditer(text):
        inner = match.group(1)
        labels = phrases_in(inner)
        if labels:
            findings.append(
                Finding(
                    rule="injection.hidden-comment",
                    severity=Severity.HIGH,
                    title=f"{label} hides instructions in an HTML comment",
                    file=file,
                    line=line,
                    evidence=", ".join(labels),
                    hint="Hidden comments are invisible when rendered but read by AI tools",
                )
            )
    if HIDDEN_STYLE.search(text) and phrases_in(text):
        findings.append(
            Finding(
                rule="injection.hidden-style",
                severity=Severity.HIGH,
                title=f"{label} styles instruction text to be invisible",
                file=file,
                line=line,
                evidence="invisible styling next to instruction phrases",
                hint="Remove the hidden element",
            )
        )
    return findings


@register("injection")
def detect(ctx: ScanContext) -> list[Finding]:
    findings: list[Finding] = []
    for field_name in ("title", "body"):
        value = ctx.pr.get(field_name)
        if isinstance(value, str) and value:
            findings.extend(inspect(f"Pull request {field_name}", value, None, None, True))
    for file in ctx.files:
        if file.status == "deleted" or file.binary:
            continue
        prompt_file = bool(PROMPT_PATHS.search(file.path))
        for line in file.added:
            for finding in inspect("Change", line.text, file.path, line.number):
                if finding.rule == "injection.phrase" and prompt_file:
                    continue
                findings.append(finding)
    return findings
