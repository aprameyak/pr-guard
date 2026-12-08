import re

from prguard.context import ScanContext
from prguard.detectors import register
from prguard.models import Finding, Severity
from prguard.patterns import REMOTE_EXEC

EXECUTABLE_SUFFIXES = (
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".jar",
    ".class",
    ".pyc",
    ".wasm",
    ".node",
    ".apk",
    ".msi",
    ".bin",
    ".o",
    ".a",
)
ARCHIVE_SUFFIXES = (".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".whl", ".egg")
HARMLESS_BINARY = (
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".ico",
    ".webp",
    ".svgz",
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".eot",
    ".pdf",
    ".mp3",
    ".mp4",
    ".mov",
    ".avif",
)
CI_FILES = re.compile(
    r"(^|/)(CODEOWNERS|\.gitlab-ci\.ya?ml|Jenkinsfile|azure-pipelines\.ya?ml|\.pre-commit-config\.ya?ml"
    r"|dependabot\.ya?ml|renovate\.json5?|Makefile|Dockerfile[^/]*|docker-compose[^/]*\.ya?ml"
    r"|\.circleci/config\.ya?ml|\.husky/[^/]+|\.githooks/[^/]+|tox\.ini|noxfile\.py|\.travis\.ya?ml)$"
)
LOCKFILES = {
    "package-lock.json": "package.json",
    "npm-shrinkwrap.json": "package.json",
    "yarn.lock": "package.json",
    "pnpm-lock.yaml": "package.json",
    "Cargo.lock": "Cargo.toml",
    "poetry.lock": "pyproject.toml",
    "uv.lock": "pyproject.toml",
    "go.sum": "go.mod",
    "Gemfile.lock": "Gemfile",
    "composer.lock": "composer.json",
}
REGISTRY_HOSTS = {
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "files.pythonhosted.org",
    "pypi.org",
    "static.crates.io",
    "crates.io",
    "index.crates.io",
    "proxy.golang.org",
    "rubygems.org",
    "repo.packagist.org",
    "codeload.github.com",
}
RESOLVED = re.compile(
    r"(?:\"resolved\"\s*:\s*\"|resolved\s+\"|tarball:\s*|url\s*=\s*\")(https?://[^\"'\s]+)"
)
SKIP_ASSERT = re.compile(
    r"@pytest\.mark\.(skip|xfail)|\bpytest\.skip\(|@unittest\.skip|\b(it|test|describe)\.(skip|only)\("
    r"|\bx(it|describe|test)\(|@Ignore\b|t\.Skip\(|#\[ignore\]"
)
ASSERTION = re.compile(
    r"\bassert|\bexpect\(|\bshould\.|\.to(Be|Equal|Have)|\bt\.(Error|Fatal)|assertEqual"
)
TEST_PATH = re.compile(
    r"(^|/)(tests?|__tests__|spec)/|(^|/)test_[^/]*\.py$|\.(test|spec)\.[jt]sx?$|_test\.go$"
)
DOCKER_ADD_URL = re.compile(r"^\s*ADD\s+https?://", re.IGNORECASE)
DOCKER_FROM = re.compile(r"^\s*FROM\s+(?:--\S+\s+)?([^\s]+)", re.IGNORECASE)
LARGE_CHANGE = 5000
GATE_CONFIG_FILES = {".prguard.yml", ".prguard.yaml", ".redteam.yml"}


def finding(rule, severity, title, file, line=None, evidence="", hint=""):
    return Finding(
        rule=rule,
        severity=severity,
        title=title,
        file=file,
        line=line,
        evidence=evidence,
        hint=hint,
    )


@register("hygiene")
def detect(ctx: ScanContext) -> list[Finding]:
    findings: list[Finding] = []
    changed = {file.path for file in ctx.files if file.status != "deleted"}
    for file in ctx.files:
        path = file.path
        name = path.rsplit("/", 1)[-1]
        lower = path.lower()

        if name in GATE_CONFIG_FILES and file.status != "deleted":
            findings.append(
                finding(
                    "hygiene.gate-config",
                    Severity.HIGH,
                    "pr-guard configuration changed",
                    path,
                    hint="Changes here can weaken the checks in later runs",
                )
            )
        elif name in GATE_CONFIG_FILES:
            findings.append(
                finding(
                    "hygiene.gate-config",
                    Severity.HIGH,
                    "pr-guard configuration deleted",
                    path,
                    hint="Deleting the configuration can weaken the checks in later runs",
                )
            )

        if file.mode == "160000":
            findings.append(
                finding(
                    "hygiene.submodule",
                    Severity.MEDIUM,
                    "Submodule added or changed",
                    path,
                    hint="Submodules pull code from another repository",
                )
            )
        if file.mode == "120000" and file.added:
            target = file.added[0].text.strip()
            outside = target.startswith("/") or ".." in target.split("/") or target.startswith("~")
            findings.append(
                finding(
                    "hygiene.symlink",
                    Severity.HIGH if outside else Severity.LOW,
                    "Symbolic link points outside the repository"
                    if outside
                    else "Symbolic link added",
                    path,
                    file.added[0].number,
                    target,
                    "Tools that follow links can read or overwrite files outside the repository",
                )
            )

        if file.status == "deleted":
            if TEST_PATH.search(path):
                findings.append(
                    finding(
                        "hygiene.test-removed",
                        Severity.MEDIUM,
                        "Test file removed",
                        path,
                        hint="Confirm the behavior is still covered",
                    )
                )
            continue

        if file.binary:
            if lower.endswith(EXECUTABLE_SUFFIXES):
                findings.append(
                    finding(
                        "hygiene.binary",
                        Severity.HIGH,
                        "Compiled binary added",
                        path,
                        hint="Build binaries in CI instead of committing them",
                    )
                )
            elif lower.endswith(ARCHIVE_SUFFIXES):
                findings.append(
                    finding(
                        "hygiene.binary",
                        Severity.MEDIUM,
                        "Archive added",
                        path,
                        hint="Archives can hide arbitrary content",
                    )
                )
            elif not lower.endswith(HARMLESS_BINARY):
                findings.append(
                    finding(
                        "hygiene.binary",
                        Severity.LOW,
                        "Binary file added",
                        path,
                        hint="Confirm what the file is and where it came from",
                    )
                )
            continue

        if file.mode == "100755" and file.old_mode == "100644":
            findings.append(
                finding(
                    "hygiene.exec-bit",
                    Severity.MEDIUM,
                    "File made executable",
                    path,
                    hint="Confirm the file should be runnable",
                )
            )
        elif (
            file.mode == "100755"
            and file.status == "added"
            and "." in name
            and not lower.endswith(
                (".sh", ".py", ".rb", ".pl", ".js", ".mjs", ".ts", ".bash", ".zsh", ".command")
            )
        ):
            findings.append(
                finding(
                    "hygiene.exec-bit", Severity.LOW, "Non-script file added as executable", path
                )
            )

        if CI_FILES.search(path) and not path.startswith(".github/workflows/"):
            severity = Severity.MEDIUM
            title = "CI or build configuration changed"
            if "CODEOWNERS" in name:
                title = "Code ownership rules changed"
            findings.append(
                finding(
                    "hygiene.ci-config",
                    severity,
                    title,
                    path,
                    hint="Changes here can weaken checks or run new code",
                )
            )

        if name.startswith("Dockerfile"):
            for line in file.added:
                if DOCKER_ADD_URL.search(line.text):
                    findings.append(
                        finding(
                            "hygiene.docker-add-url",
                            Severity.MEDIUM,
                            "Dockerfile downloads with ADD",
                            path,
                            line.number,
                            line.text.strip(),
                            "Use a pinned, verified download",
                        )
                    )
                if REMOTE_EXEC.search(line.text):
                    findings.append(
                        finding(
                            "hygiene.docker-remote-exec",
                            Severity.HIGH,
                            "Dockerfile pipes a download to a shell",
                            path,
                            line.number,
                            line.text.strip(),
                            "Download, verify a checksum, then run",
                        )
                    )
                match = DOCKER_FROM.match(line.text)
                if match:
                    image = match.group(1)
                    if (
                        "@sha256:" not in image
                        and (":" not in image or image.endswith(":latest"))
                        and image.lower() != "scratch"
                        and "$" not in image
                    ):
                        findings.append(
                            finding(
                                "hygiene.docker-unpinned",
                                Severity.LOW,
                                "Base image is not pinned",
                                path,
                                line.number,
                                image,
                                "Pin the image by digest",
                            )
                        )

        if name in LOCKFILES:
            manifest = LOCKFILES[name]
            directory = path[: -len(name)]
            if f"{directory}{manifest}" not in changed:
                findings.append(
                    finding(
                        "hygiene.lockfile-only",
                        Severity.MEDIUM,
                        "Lockfile changed without a manifest change",
                        path,
                        hint="Lockfile edits can swap packages without changing declarations",
                    )
                )
            for line in file.added:
                match = RESOLVED.search(line.text)
                if not match:
                    continue
                host = re.sub(r"^https?://", "", match.group(1)).split("/")[0].split(":")[0].lower()
                if host not in REGISTRY_HOSTS:
                    findings.append(
                        finding(
                            "hygiene.lockfile-host",
                            Severity.HIGH,
                            "Lockfile resolves a package from an unusual host",
                            path,
                            line.number,
                            match.group(1)[:200],
                            "Check why the package is not fetched from the registry",
                        )
                    )

        if name == ".gitmodules":
            for line in file.added:
                if re.search(r"url\s*=\s*(http://|git://|ssh://|file:)", line.text):
                    findings.append(
                        finding(
                            "hygiene.submodule",
                            Severity.MEDIUM,
                            "Submodule uses an insecure or local URL",
                            path,
                            line.number,
                            line.text.strip(),
                        )
                    )

        if TEST_PATH.search(path):
            skips = [line for line in file.added if SKIP_ASSERT.search(line.text)]
            for line in skips[:5]:
                findings.append(
                    finding(
                        "hygiene.test-skipped",
                        Severity.MEDIUM,
                        "Test skipped or disabled",
                        path,
                        line.number,
                        line.text.strip(),
                        "Skipped tests stop protecting behavior",
                    )
                )
            removed = sum(1 for line in file.removed if ASSERTION.search(line.text))
            added = sum(1 for line in file.added if ASSERTION.search(line.text))
            if removed >= 3 and added == 0:
                findings.append(
                    finding(
                        "hygiene.assertions-removed",
                        Severity.MEDIUM,
                        "Assertions removed from tests",
                        path,
                        evidence=f"{removed} assertion lines removed, none added",
                        hint="Confirm the behavior is still checked",
                    )
                )

        if len(file.added) >= LARGE_CHANGE:
            findings.append(
                finding(
                    "hygiene.large-change",
                    Severity.LOW,
                    "Very large change in one file",
                    path,
                    evidence=f"{len(file.added)} lines added",
                    hint="Large generated or minified files hide changes",
                )
            )
    return findings
