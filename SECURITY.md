# Security

pr-guard is a security tool, so bugs that let a pull request hide a change, forge a report or reach secrets are treated as vulnerabilities.

Report them privately through GitHub's "Report a vulnerability" option on this repository. Please include the rule or workflow involved, a minimal pull request or diff that reproduces it, and what you expected.

In scope: detector bypasses with a concrete payload, report injection, configuration bypasses, workflow design flaws that expose secrets or run untrusted code in the trusted stage.

Out of scope: findings the documentation already lists as heuristic limits.
