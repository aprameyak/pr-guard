import re
from collections.abc import Callable
from dataclasses import dataclass

from prguard.context import ScanContext
from prguard.detectors import register
from prguard.models import Finding, Severity
from prguard.patterns import REMOTE_EXEC

SKIP_SUFFIXES = (
    ".md",
    ".rst",
    ".txt",
    ".lock",
    ".sum",
    ".map",
    ".min.js",
    ".min.css",
    ".svg",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".pdf",
    ".csv",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
)
SKIP_NAMES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "Cargo.lock", "poetry.lock"}

NETWORK = re.compile(
    r"requests\.|urllib|urlopen|http\.client|httpx|aiohttp|socket\.|fetch\(|axios|XMLHttpRequest"
    r"|\bcurl\b|\bwget\b|\bnc\b|Invoke-WebRequest|\biwr\b|net\.connect|https?://",
    re.IGNORECASE,
)
SECRET_PATHS = re.compile(
    r"\.ssh/(id_|authorized_keys)|\.aws/credentials|\.config/gcloud|/etc/(shadow|passwd)"
    r"|\.docker/config\.json|\.kube/config|\.git-credentials|\.netrc|\.npmrc"
    r"|Login Data|Local State|Cookies\b|keychain",
    re.IGNORECASE,
)
SINKS = re.compile(
    r"pastebin\.com|transfer\.sh|ngrok(-free)?\.(io|app|dev)|webhook\.site|requestbin|pipedream\.net"
    r"|discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|\.oast\.(pro|live|site|fun|online)"
    r"|interact\.sh|burpcollaborator|canarytokens|pipedream|beeceptor|trycloudflare\.com",
    re.IGNORECASE,
)
RAW_IP = re.compile(r"https?://(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})")


@dataclass(frozen=True)
class Rule:
    rule: str
    severity: Severity
    title: str
    hint: str
    regex: re.Pattern[str]
    guard: Callable[[str, re.Match[str]], bool] | None = None


def r(rule, severity, title, hint, pattern, guard=None):
    return Rule(rule, severity, title, hint, re.compile(pattern), guard)


def not_method(text: str, match: re.Match[str]) -> bool:
    start = match.start()
    return start == 0 or text[start - 1] not in ".\"'"


def has_argument(text: str, match: re.Match[str]) -> bool:
    return not text[match.end() :].lstrip().startswith(")") and not_method(text, match)


def interpolated(text: str, match: re.Match[str]) -> bool:
    rest = text[match.start() :]
    return bool(re.search(r"f[\"']|\$\{|%s|\.format\(|\+\s*\w|%\s*\(|\{\w", rest))


RULES = [
    r(
        "code.decode-exec",
        Severity.HIGH,
        "Decoded data is executed",
        "Decode and inspect the payload, then commit the plain code",
        r"\b(exec|eval)\s*\(\s*(compile\s*\(\s*)?(__import__\(['\"]base64['\"]\)\.|base64\.|codecs\.decode|"
        r"zlib\.decompress|bytes\.fromhex|binascii\.|marshal\.loads|pickle\.loads)"
        r"|\b(eval|Function|setTimeout|setInterval)\s*\(\s*(atob|Buffer\.from)\s*\("
        r"|new\s+Function\s*\(\s*(atob|Buffer\.from)",
    ),
    r(
        "code.fetch-exec",
        Severity.HIGH,
        "Downloaded content is executed",
        "Never execute content fetched at run time",
        r"\b(exec|eval)\s*\(\s*(requests\.(get|post)|urllib\.request\.urlopen|urlopen|httpx\.(get|post))"
        r"|\b(iex|Invoke-Expression)\b[^\n]*(iwr|Invoke-WebRequest|DownloadString|WebClient)"
        r"|(DownloadString|DownloadFile)\s*\([^\n]*\)\s*\|\s*(iex|Invoke-Expression)"
        r"|\beval\s*\(\s*await\s+fetch|\bnew\s+Function\s*\(\s*await\s+",
    ),
    r(
        "code.remote-pipe-shell",
        Severity.HIGH,
        "Script downloaded and piped to a shell",
        "Download, verify a checksum, then run",
        REMOTE_EXEC.pattern,
    ),
    r(
        "code.env-exfil",
        Severity.HIGH,
        "Environment variables sent over the network",
        "Do not transmit the process environment",
        r"(os\.environ|process\.env|\benv\b|printenv)[^\n]*(requests\.(post|put)|urlopen|fetch\(|"
        r"http|socket|curl|wget|nc\s)|(requests\.(post|put)|urlopen|fetch\(|curl|wget)[^\n]*"
        r"(os\.environ|process\.env|printenv|\$\(env\)|dict\(os\.environ)",
    ),
    r(
        "code.exfil-sink",
        Severity.HIGH,
        "Reference to a known data collection endpoint",
        "Remove it unless it is a documented integration",
        SINKS.pattern,
    ),
    r(
        "code.reverse-shell",
        Severity.CRITICAL,
        "Reverse shell",
        "Remove it. This gives a remote party a shell on the machine",
        r"/dev/(tcp|udp)/|\bnc(at)?\b[^\n]*\s-[A-Za-z]*e\b|\bnc(at)?\b[^\n]*--exec"
        r"|socat\b[^\n]*(?i:exec):|\bmkfifo\b[^\n]*\bnc(at)?\b|pty\.spawn\s*\("
        r"|socket[^\n]*\bdup2\b|\bdup2\b[^\n]*socket|ruby\s+-rsocket|perl\s+-e[^\n]*socket",
    ),
    r(
        "code.cryptominer",
        Severity.HIGH,
        "Cryptocurrency miner",
        "Remove the miner",
        r"\bxmrig\b|stratum\+(tcp|ssl)://|coinhive|minexmr|supportxmr|moneroocean|nanopool\.org",
    ),
    r(
        "code.persistence-ssh",
        Severity.HIGH,
        "Writes to authorized_keys",
        "Never modify SSH access from application code",
        r"(>>?|open\([^)]*['\"]a|write)[^\n]*authorized_keys|authorized_keys[^\n]*(>>|write\()",
    ),
    r(
        "code.persistence",
        Severity.HIGH,
        "Installs a persistent job",
        "Remove scheduled or startup persistence",
        r"\bcrontab\s+-(?![lr]\b)|/etc/cron\.|\blaunchctl\s+(load|bootstrap)|\bsystemctl\s+enable"
        r"|>>\s*~?/?[^\s]*\.(bashrc|zshrc|profile|bash_profile)\b",
    ),
    r(
        "code.eval-dynamic",
        Severity.MEDIUM,
        "Dynamic code evaluation",
        "Avoid eval and exec on non-literal input",
        r"(?<![\w.])(eval|exec)\s*\(",
        has_argument,
    ),
    r(
        "code.shell-interpolation",
        Severity.MEDIUM,
        "Shell command built from variables",
        "Pass an argument list and avoid shell=True",
        r"subprocess\.\w+\([^)]*shell\s*=\s*True|\bos\.(system|popen)\s*\(|child_process\.exec\s*\(|\bexecSync\s*\(",
        interpolated,
    ),
    r(
        "code.obfuscated-string",
        Severity.MEDIUM,
        "Obfuscated string construction",
        "Replace with the plain string",
        r"(\\x[0-9a-fA-F]{2}){16,}|(chr\(\d+\)\s*\+\s*){6,}|String\.fromCharCode\((\s*\d+\s*,){8,}"
        r"|(\\u[0-9a-fA-F]{4}){12,}",
    ),
    r(
        "code.long-blob",
        Severity.MEDIUM,
        "Long encoded blob in source",
        "Store binary data as a file with a checksum",
        r"[A-Za-z0-9+/]{300,}={0,2}",
    ),
]


def credential_read(line: str) -> tuple[Severity, str] | None:
    if not SECRET_PATHS.search(line):
        return None
    if NETWORK.search(line):
        return Severity.HIGH, "Credential file referenced next to network access"
    if re.search(r"\b(open|read|readFile|readFileSync|cat|cp|scp|tar|zip)\b", line):
        return Severity.MEDIUM, "Credential file read"
    return None


def raw_ip(line: str) -> str | None:
    for match in RAW_IP.finditer(line):
        a, b, c, d = (int(match.group(i)) for i in range(1, 5))
        if max(a, b, c, d) > 255:
            continue
        if a in (10, 127, 0) or (a == 192 and b == 168) or (a == 172 and 16 <= b <= 31):
            continue
        if a == 169 and b == 254:
            return match.group(0)
        if a >= 224:
            continue
        return match.group(0)
    return None


def skipped(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return name in SKIP_NAMES or path.lower().endswith(SKIP_SUFFIXES)


@register("code")
def detect(ctx: ScanContext) -> list[Finding]:
    findings: list[Finding] = []
    for file in ctx.files:
        if file.status == "deleted" or file.binary or skipped(file.path):
            continue
        for line in file.added:
            text = line.text
            if len(text) > 200_000:
                continue
            seen: set[str] = set()

            def add(rule, severity, title, hint, evidence, seen=seen, line=line, file=file):
                if rule in seen:
                    return
                seen.add(rule)
                findings.append(
                    Finding(
                        rule=rule,
                        severity=severity,
                        title=title,
                        file=file.path,
                        line=line.number,
                        evidence=evidence[:200],
                        hint=hint,
                    )
                )

            for rule in RULES:
                match = rule.regex.search(text)
                if not match:
                    continue
                if rule.guard and not rule.guard(text, match):
                    continue
                shown = match.group(0)
                if rule.rule == "code.long-blob":
                    shown = shown[:40] + "…"
                add(rule.rule, rule.severity, rule.title, rule.hint, shown)
            cred = credential_read(text)
            if cred:
                add(
                    "code.credential-read",
                    cred[0],
                    cred[1],
                    "Do not read credential stores from application code",
                    text.strip(),
                )
            ip = raw_ip(text)
            if ip:
                add(
                    "code.raw-ip",
                    Severity.MEDIUM,
                    "Connection to a raw public IP address",
                    "Use a documented hostname",
                    ip,
                )
    return findings
