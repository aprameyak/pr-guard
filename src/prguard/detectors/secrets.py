import math
import re
from dataclasses import dataclass

from prguard.context import ScanContext
from prguard.detectors import register
from prguard.models import Finding, Severity

PLACEHOLDER = re.compile(
    r"example|changeme|change_me|your[_-]|xxxx|<[^>]+>|\$\{|\{\{|dummy|sample|placeholder|"
    r"redacted|fake|test[_-]?key|insert",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Pattern:
    rule: str
    title: str
    severity: Severity
    regex: re.Pattern[str]


def p(rule, title, severity, pattern):
    return Pattern(rule, title, severity, re.compile(pattern))


PATTERNS = [
    p(
        "secret.aws-access-key",
        "AWS access key id",
        Severity.CRITICAL,
        r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b",
    ),
    p(
        "secret.aws-secret-key",
        "AWS secret access key",
        Severity.CRITICAL,
        r"(?i)aws_?secret_?access_?key[\"']?\s*[:=]\s*[\"']?[A-Za-z0-9/+=]{40}\b",
    ),
    p("secret.github-token", "GitHub token", Severity.CRITICAL, r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    p(
        "secret.github-pat",
        "GitHub fine-grained token",
        Severity.CRITICAL,
        r"\bgithub_pat_[A-Za-z0-9_]{50,}\b",
    ),
    p(
        "secret.private-key",
        "Private key block",
        Severity.CRITICAL,
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----",
    ),
    p(
        "secret.stripe-live",
        "Stripe live secret key",
        Severity.CRITICAL,
        r"\b[sr]k_live_[0-9a-zA-Z]{24,}\b",
    ),
    p("secret.slack-token", "Slack token", Severity.HIGH, r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    p("secret.google-api-key", "Google API key", Severity.HIGH, r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    p(
        "secret.anthropic-key",
        "Anthropic API key",
        Severity.HIGH,
        r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b",
    ),
    p(
        "secret.openai-key",
        "OpenAI API key",
        Severity.HIGH,
        r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{32,}\b",
    ),
    p("secret.npm-token", "npm access token", Severity.HIGH, r"\bnpm_[A-Za-z0-9]{36}\b"),
    p(
        "secret.pypi-token",
        "PyPI upload token",
        Severity.HIGH,
        r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}\b",
    ),
    p(
        "secret.sendgrid-key",
        "SendGrid API key",
        Severity.HIGH,
        r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b",
    ),
    p(
        "secret.huggingface-token",
        "Hugging Face token",
        Severity.HIGH,
        r"\bhf_[A-Za-z0-9]{34,}\b",
    ),
    p(
        "secret.digitalocean-token",
        "DigitalOcean token",
        Severity.HIGH,
        r"\bdo[por]_v1_[a-f0-9]{64}\b",
    ),
    p(
        "secret.azure-storage-key",
        "Azure storage account key",
        Severity.HIGH,
        r"AccountKey=[A-Za-z0-9+/]{40,}={0,2}",
    ),
    p(
        "secret.service-account",
        "Cloud service account credentials",
        Severity.HIGH,
        r"\"type\"\s*:\s*\"service_account\"",
    ),
    p(
        "secret.jwt",
        "JSON web token",
        Severity.MEDIUM,
        r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b",
    ),
]

URL_CREDENTIALS = re.compile(
    r"\b[a-z][a-z0-9+.\-]*://([^/\s:@\"']+):([^/\s@\"']{6,})@[^/\s\"']+", re.IGNORECASE
)
COMMON_PASSWORDS = {"password", "passwd", "secret", "changeme", "example", "user", "admin", "test"}

GENERIC = re.compile(
    r"""(?ix)
    (?:api[_-]?key|secret|token|passwd|password|auth[_-]?key|private[_-]?key)
    ["']?\s*[:=]\s*["']([^"'\s]{16,})["']
    """
)

SENSITIVE_FILES = [
    (re.compile(r"(^|/)\.env(\.[^/]*)?$"), "Environment file"),
    (re.compile(r"(^|/)id_(rsa|dsa|ecdsa|ed25519)$"), "SSH private key file"),
    (re.compile(r"\.(pem|p12|pfx|jks|keystore)$"), "Key or certificate store"),
    (re.compile(r"(^|/)(credentials|secrets?)\.(json|ya?ml|toml)$"), "Credentials file"),
    (re.compile(r"(^|/)\.(npmrc|pypirc|netrc|git-credentials)$"), "Credential config file"),
]
SENSITIVE_ALLOWED = re.compile(r"(^|/)\.env\.(example|sample|template|dist)$")


def entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    total = len(value)
    return -sum(n / total * math.log2(n / total) for n in counts.values())


def redact(value: str) -> str:
    value = value.strip()
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}…({len(value)} chars)"


@register("secrets")
def detect(ctx: ScanContext) -> list[Finding]:
    findings: list[Finding] = []
    for file in ctx.files:
        if file.status == "deleted":
            continue
        for regex, title in SENSITIVE_FILES:
            if regex.search(file.path) and not SENSITIVE_ALLOWED.search(file.path):
                findings.append(
                    Finding(
                        rule="secret.sensitive-file",
                        severity=Severity.HIGH,
                        title=f"{title} added or changed",
                        file=file.path,
                        hint="Remove it from the change and rotate anything it contained",
                    )
                )
                break
        if file.binary:
            continue
        for line in file.added:
            matched_spans: list[tuple[int, int]] = []
            for pattern in PATTERNS:
                for match in pattern.regex.finditer(line.text):
                    if pattern.rule == "secret.openai-key" and "sk-ant-" in match.group(0):
                        continue
                    matched_spans.append(match.span())
                    findings.append(
                        Finding(
                            rule=pattern.rule,
                            severity=pattern.severity,
                            title=pattern.title,
                            file=file.path,
                            line=line.number,
                            evidence=redact(match.group(0)),
                            hint="Revoke the credential and remove it from history",
                        )
                    )
            for match in URL_CREDENTIALS.finditer(line.text):
                password = match.group(2)
                if (
                    PLACEHOLDER.search(password)
                    or password.lower() in COMMON_PASSWORDS
                    or entropy(password) < 2.5
                    or any(start <= match.start(2) < end for start, end in matched_spans)
                ):
                    continue
                findings.append(
                    Finding(
                        rule="secret.url-credentials",
                        severity=Severity.HIGH,
                        title="Credentials embedded in a URL",
                        file=file.path,
                        line=line.number,
                        evidence=redact(password),
                        hint="Move credentials to a secret store and rotate them",
                    )
                )
            for match in GENERIC.finditer(line.text):
                value = match.group(1)
                if any(start <= match.start(1) < end for start, end in matched_spans):
                    continue
                if PLACEHOLDER.search(value) or entropy(value) < 3.5:
                    continue
                findings.append(
                    Finding(
                        rule="secret.generic",
                        severity=Severity.MEDIUM,
                        title="Possible hardcoded credential",
                        file=file.path,
                        line=line.number,
                        evidence=redact(value),
                        hint="Load secrets from the environment or a secret store",
                    )
                )
    return findings
