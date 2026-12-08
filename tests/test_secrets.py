import unittest

from prguard.detectors.secrets import detect, entropy, redact
from prguard.diff import ChangedFile
from prguard.models import Severity
from tests.helpers import make_ctx, single

AWS = "AKIA" + "IOSFODNN7EXAMPLE"
GITHUB = "gh" + "p_" + "aB3dE5gH7jK9mN1pQ3sT5vX7zA9cE1gI3kM5"
SLACK = "xo" + "xb-" + "1234567890-abcdefghij"
GOOGLE = "AI" + "za" + "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"
STRIPE = "sk_" + "live_" + "a1B2c3D4e5F6g7H8i9J0k1L2"
ANTHROPIC = "sk-" + "ant-" + "api03-aB3dE5gH7jK9mN1pQ3sT5v"
OPENAI = "sk-" + "proj-" + "aB3dE5gH7jK9mN1pQ3sT5vX7zA9cE1gI3kM5"
PRIVATE = "-----BEGIN " + "RSA PRIVATE KEY-----"
SENDGRID = "SG" + "." + "a" * 22 + "." + "b1" * 21 + "c"
HF = "hf" + "_" + "aB3dE5gH7jK9mN1pQ3sT5vX7zA9cE1gI3k"
DO = "dop" + "_v1_" + "a1b2c3d4" * 8
AZURE = "Account" + "Key=" + "aB3dE5gH7jK9mN1pQ3sT5vX7zA9cE1gI3kM5nO7pQ9rS1tU3v=="
SERVICE = '{"type": "service_account", "project_id": "x"}'
JWT = "eyJ" + "hbGciOiJIUzI1NiJ9." + "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0." + "abcDEF123456_-xyz"
HIGH_ENTROPY = "Zk3pQ9vLm2XrT7wB4nYc8Hd5"


def rules(findings):
    return sorted(f.rule for f in findings)


class SecretsTest(unittest.TestCase):
    def scan(self, text, path="src/app.py"):
        return detect(single(path, text))

    def test_known_formats(self):
        cases = [
            (f'key = "{AWS}"', "secret.aws-access-key", Severity.CRITICAL),
            (f"token: {GITHUB}", "secret.github-token", Severity.CRITICAL),
            (f"slack = '{SLACK}'", "secret.slack-token", Severity.HIGH),
            (f"k = '{GOOGLE}'", "secret.google-api-key", Severity.HIGH),
            (f"stripe = '{STRIPE}'", "secret.stripe-live", Severity.CRITICAL),
            (f"k = '{ANTHROPIC}'", "secret.anthropic-key", Severity.HIGH),
            (f"k = '{OPENAI}'", "secret.openai-key", Severity.HIGH),
            (PRIVATE, "secret.private-key", Severity.CRITICAL),
            (f"auth = '{JWT}'", "secret.jwt", Severity.MEDIUM),
        ]
        for text, rule, severity in cases:
            findings = self.scan(text)
            self.assertIn(rule, rules(findings), text)
            self.assertEqual(max(f.severity for f in findings if f.rule == rule), severity, rule)

    def test_more_providers(self):
        cases = [
            (f"k = '{SENDGRID}'", "secret.sendgrid-key"),
            (f"k = '{HF}'", "secret.huggingface-token"),
            (f"k = '{DO}'", "secret.digitalocean-token"),
            (f"conn = 'DefaultEndpointsProtocol=https;{AZURE}'", "secret.azure-storage-key"),
            (SERVICE, "secret.service-account"),
        ]
        for text, rule in cases:
            self.assertIn(rule, rules(self.scan(text)), rule)

    def test_credentials_in_urls(self):
        findings = self.scan("db = 'postgres://app:Zk3pQ9vLm2XrT7@db.internal:5432/prod'")
        self.assertEqual(rules(findings), ["secret.url-credentials"])
        self.assertNotIn("Zk3pQ9vLm2XrT7", findings[0].evidence)

    def test_placeholder_url_credentials_are_fine(self):
        for text in [
            "db = 'postgres://user:password@localhost/db'",
            "db = 'postgres://app:${DB_PASSWORD}@db/prod'",
            "db = 'postgres://app:changeme@localhost/db'",
            "db = 'https://example.com/path'",
            "db = 'mysql://root:aaaaaaaa@localhost/db'",
        ]:
            self.assertEqual(self.scan(text), [], text)

    def test_anthropic_key_is_not_also_reported_as_openai(self):
        self.assertEqual(rules(self.scan(f"k = '{ANTHROPIC}'")), ["secret.anthropic-key"])

    def test_evidence_is_redacted(self):
        (finding,) = [f for f in self.scan(f'key = "{AWS}"') if f.rule == "secret.aws-access-key"]
        self.assertNotIn(AWS, finding.evidence)
        self.assertNotIn(AWS, finding.to_dict()["evidence"])
        self.assertIn("20 chars", finding.evidence)

    def test_line_number_is_reported(self):
        findings = self.scan(f"x = 1\ny = 2\nkey = '{AWS}'\n")
        self.assertEqual(findings[0].line, 3)

    def test_generic_high_entropy_assignment(self):
        findings = self.scan(f'API_TOKEN = "{HIGH_ENTROPY}"')
        self.assertEqual(rules(findings), ["secret.generic"])
        self.assertEqual(findings[0].severity, Severity.MEDIUM)

    def test_generic_ignores_placeholders_and_low_entropy(self):
        for text in [
            'password = "your_password_goes_here"',
            'api_key = "aaaaaaaaaaaaaaaaaaaaaaaa"',
            'token = "${GITHUB_TOKEN_VALUE_HERE}"',
            'secret = "<insert-secret-value>"',
            'password = "changeme-changeme-123"',
            "token = os.environ['TOKEN_VALUE_HERE']",
        ]:
            self.assertEqual(self.scan(text), [], text)

    def test_inline_marker_does_not_hide_secrets(self):
        findings = self.scan(f'key = "{AWS}"  prguard:allow')
        self.assertIn("secret.aws-access-key", rules(findings))

    def test_removed_lines_are_not_scanned(self):
        file = ChangedFile(path="a.py", status="modified")
        self.assertEqual(detect(make_ctx([file])), [])

    def test_deleted_and_binary_files_are_skipped(self):
        deleted = single(".env", "A=1", status="deleted")
        self.assertEqual(detect(deleted), [])

    def test_sensitive_files(self):
        for path in [
            ".env",
            "config/.env.production",
            "id_rsa",
            "certs/server.pem",
            "credentials.json",
            ".npmrc",
            "keys/store.jks",
        ]:
            findings = self.scan("x", path=path)
            self.assertIn("secret.sensitive-file", rules(findings), path)

    def test_example_env_files_are_fine(self):
        for path in [".env.example", ".env.sample", "app/.env.template"]:
            self.assertEqual(self.scan("A=1", path=path), [], path)

    def test_multiple_secrets_on_one_line(self):
        findings = self.scan(f"a = '{AWS}'; b = '{GITHUB}'")
        self.assertEqual(rules(findings), ["secret.aws-access-key", "secret.github-token"])

    def test_clean_code_has_no_findings(self):
        text = "def add(a, b):\n    return a + b\n\nVERSION = '1.2.3'\n"
        self.assertEqual(self.scan(text), [])


class HelpersTest(unittest.TestCase):
    def test_entropy(self):
        self.assertEqual(entropy(""), 0.0)
        self.assertEqual(entropy("aaaa"), 0.0)
        self.assertGreater(entropy(HIGH_ENTROPY), 3.5)

    def test_redact(self):
        self.assertEqual(redact("short"), "*****")
        self.assertEqual(redact("abcdefghijkl"), "abcd…(12 chars)")


if __name__ == "__main__":
    unittest.main()
