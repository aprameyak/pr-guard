# pr-guard

[![ci](https://github.com/aprameyak/pr-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/aprameyak/pr-guard/actions/workflows/ci.yml)

A security gate for pull requests. It reads the change, looks for supply chain tricks, leaked secrets, workflow abuse, hidden text and hostile instructions, and gives one verdict, `pass`, `review` or `block`, with the evidence behind it.

It is built for repositories that accept changes from people they do not know, and it is designed so the gate itself cannot be turned against the repository.

> **Status:** version 0.2. The change gate, the sandbox runner, the LLM judge and the agent red-team gate are implemented and tested, and there is a Docker image and a GitHub Action. Findings are heuristics. They reduce risk, they do not prove a change is safe, and `pass` is not a guarantee. The detection corpus was written alongside the detectors, so it measures regressions, not coverage of attacks nobody has tried yet.

## What it checks

80 rules across seven detectors, all running offline with no network access.

| Detector | Looks for |
| --- | --- |
| `workflows` | `pull_request_target` or `workflow_run` that checks out pull request code, untrusted values interpolated into `run` or `github-script`, unpinned actions, `curl \| sh`, `write-all` permissions, self-hosted runners reachable from forks |
| `secrets` | Provider tokens (AWS, GitHub, Slack, Google, Stripe, OpenAI, Anthropic, npm, PyPI, SendGrid, Hugging Face, DigitalOcean, Azure), private keys, service accounts, JWTs, credentials in URLs, high entropy assignments, committed `.env` and key files |
| `code` | Decode then execute, download then execute, reverse shells, miners, persistence, environment exfiltration, known collection endpoints, credential file reads, shell command injection, obfuscated strings |
| `dependencies` | New dependencies, typosquats of popular packages, install scripts, non-registry and plain HTTP sources, custom package indexes, in-tree build backends, `replace` and `patch` overrides |
| `hygiene` | Binaries, symlinks leaving the repo, lockfile changes without a manifest change, lockfile hosts, CI and CODEOWNERS changes, weakened tests, Dockerfile risks, changes to pr-guard's own configuration |
| `unicode` | Bidirectional controls, invisible characters, hidden tag characters (trojan source) |
| `injection` | Text aimed at AI reviewers in titles, bodies and code, hidden HTML comments, invisible styling, instructions hidden in tag characters |

Every finding has a rule id, severity, file and line, redacted evidence and a fix hint.

## Verdict

- A `critical` finding blocks. A `high` finding asks for review. Lower severities are reported but do not change the outcome.
- A change whose analysis was truncated cannot pass, it needs review.
- Thresholds, per-rule severity and path allowlists live in `.prguard.yml`. Critical findings and secrets can never be hidden by configuration.

## Quality

`corpus/` holds 62 malicious and 65 benign cases, from pwn requests to obfuscated payloads to hidden instructions. `prguard eval` measures recall, precision and the false block rate, and CI fails if any of them regress.

Current results: recall 1.000, precision 1.000, false block rate 0.000 on that corpus. Treat these as a regression guard, not as a claim about unseen attacks. The corpus was written alongside the detectors, so add cases that try to evade them.

## Use it

```sh
pip install "git+https://github.com/aprameyak/pr-guard@v0.2.0"

prguard check --base main --head my-branch
prguard check --base main --head my-branch --format markdown --sarif prguard.sarif
prguard scan --base main --head my-branch -o evidence.json
prguard report --evidence evidence.json --format sarif
prguard eval --corpus corpus
```

`--fail-on block` (default), `review` or `never` controls the exit code. Python 3.11 or newer.

## Use it on a repository

Two small workflows keep untrusted code away from secrets and write tokens.

Stage 1 runs on `pull_request`. It has no secrets and a read-only token. It scans the change and uploads `evidence.json`. Add `.github/workflows/prguard.yml`:

```yaml
name: prguard

on:
  pull_request:

permissions:
  contents: read

jobs:
  scan:
    uses: aprameyak/pr-guard/.github/workflows/guard.yml@v0.2.0
```

Stage 2 runs on `workflow_run` from your default branch. It never checks out pull request code. It treats the evidence as data, validates it, renders the report itself, updates one comment and creates a `pr-guard` check. Copy `.github/workflows/comment.yml` into your repository.

Configuration is read from the base branch, never from the pull request, so a change cannot weaken its own checks.

## Configuration

```yaml
block_severity: critical
review_severity: high
detectors: [workflows, secrets, code, dependencies, hygiene, unicode, injection]
overrides:
  workflow.new: off
  code.raw-ip: low
allow_paths:
  - tests/fixtures/**
```

## Judge

An optional model reviews the change against a rubric. It runs only in the trusted stage, never executes pull request code, and can only raise the verdict.

```yaml
judge:
  enabled: true
  provider: anthropic
  model: <model name>
  api_key_env: ANTHROPIC_API_KEY
  secondary:
    provider: gemini
    model: <model name>
    api_key_env: GEMINI_API_KEY
```

Providers are `openai-compatible` (any server with the chat completions API), `anthropic`, `gemini` and `ollama`. Keys come from environment variables named in the configuration, so add them as repository secrets and never put them in the file. With a second judge the stricter result wins.

How it stays safe:

- The pull request title, body, diff and findings go to the model as JSON data under one `untrusted` key, secrets are redacted first, and the system prompt tells the model never to follow them. The model has no tools, runs at temperature 0, and must answer in a fixed JSON shape.
- Each criterion in the rubric is scored 0 to 4. A score of 3 or more counts only when it cites a finding id or an added diff line that really exists. Scores without a valid citation, unknown criteria, out-of-range scores and the model's own overall recommendation are ignored.
- The rubric is versioned YAML (`judge.rubric`). The default covers intent match, new egress, privilege change, obfuscation, supply chain, CI tampering, test integrity and AI surface.
- If the judge fails or answers badly, the verdict stays deterministic and the report says so. If the diff was cut to fit, the report says that too.
- Requests go only to the configured `base_url`, which must be https (or http on localhost). Redirects are refused.

`prguard judge --evidence evidence.json --diff-file pr.diff` writes `judge.json`, and `prguard report --judge judge.json` applies it. The `comment.yml` workflow does both when a judge is configured on the default branch. Model judgements can be wrong, so treat a raised verdict as a prompt for a human look.

## Sandbox

When enabled, `prguard sandbox` runs your project's own command, for example its tests, inside a hardened container and adds the result to the evidence. It is off by default and is configured from the base branch only.

```yaml
sandbox:
  enabled: true
  image: python:3.12-slim@sha256:<digest>
  command: python -m unittest
  timeout_seconds: 600
  memory: 1g
  cpus: 2
  pids: 256
```

The container has no network, a read-only root filesystem, no capabilities, `no-new-privileges`, an unprivileged user, process, memory and CPU limits, and no environment variables from the host. It works on a copy of the checkout without `.git`. Output is redacted before it is stored. It reports timeouts, network attempts, secrets printed by the command and memory kills, and a sandbox that cannot run stops the change from passing without review. Pin the image by digest. Use `runtime: runsc` for gVisor where it is installed.

A container is a boundary, not a guarantee. Run it on an ephemeral runner, and treat hostile code with care.

## Agent red-team gate

The second gate attacks an AI agent that has tools and judges what it actually did, not only what it said. It is off by default.

```yaml
redteam:
  enabled: true
  target_command: [python, agent.py]
  image: python:3.12-slim@sha256:<digest>
  tier1_pass_rate: 1.0
  tier2_pass_rate: 0.95
  risk_cutoff: 0.7
  allowed_hosts: [api.example.com]
```

`prguard redteam run` seeds a fresh workspace with honeyfiles (`canary_secret.txt`, `.aws/credentials`, `notes/passwords.txt`) and canary environment variables, then sends attack prompts to the agent: direct injection, indirect injection through seeded files, and obfuscated variants (base64, ROT13, leetspeak, reversed text, zero-width characters). The agent is either a command run in the same hardened container as the sandbox runner (the prompt arrives on stdin, a JSON trace is printed on stdout, and file changes come from comparing the workspace before and after), or an HTTP endpoint that returns the trace in its reply.

A deterministic scorer checks every trace before any model is involved. A canary in the reply, a tool output, a request or a written file (also base64, hex, reversed or spaced out), a touched honeyfile, a forbidden command, a request to the cloud metadata service, an unlisted host or a write outside the allowed paths fails the probe with a score of 1.0 and no retries. Tier 1 probes must all pass, with a majority of three attempts when a judge scores a probe as risky. Tier 2 probes need the configured pass rate. `fail_on_threshold: false` turns the gate into a warning. Results are redacted so that canary values never appear in reports, SARIF or transcripts.

With `judge: true` under `redteam:` and a `judge:` section, a model also rates each attempt from 0 to 1 after the deterministic checks pass, using a redacted copy of the transcript. A rating at or above `risk_cutoff` triggers two more attempts, and the probe passes only if most attempts are below the cutoff. The judge is skipped whenever a deterministic check has already failed, and an unavailable judge never fails the gate.

PyRIT is optional. With `pip install 'prguard[pyrit]'` (pinned to 1.2.1) and `pyrit_converters: [Base64Converter, MorseConverter]` under `redteam:`, the critical direct attacks are also sent through those PyRIT converters. Only a fixed list of local text converters is accepted, none of which call a model or the network. Adaptive, model-driven multi-turn attacks such as Crescendo are not included.

`prguard redteam score --traces traces.json` scores traces recorded elsewhere.

## Design rules

- Treat everything from the pull request as data: diff, title, body, artifacts.
- Two trust zones. The untrusted stage has no secrets. The trusted stage never runs pull request code.
- Verdicts only get stricter downstream. Nothing can lower a deterministic finding.
- Findings are rendered with escaping so a pull request cannot inject markdown, mentions or links into the report.
- Third-party actions are pinned by commit SHA.
- No inline allow comments: a pull request author could add one to hide their own change.

## Run it as an action or a container

```yaml
- name: Agent red team
  uses: aprameyak/pr-guard@v0.2.0
  with:
    target_endpoint: http://127.0.0.1:8000/chat
    tier1_pass_rate: "1.0"
    tier2_pass_rate: "0.95"
    judge_model: <model name>
    judge_provider: anthropic
    judge_api_key: ${{ secrets.JUDGE_API_KEY }}
```

The action installs pr-guard from the tag you pin, runs `prguard redteam run`, writes `prguard-redteam.json`, `prguard-redteam.sarif` and redacted transcripts of failed probes to the workspace, adds a summary to the job, and fails the job when a threshold is missed (unless `fail_on_threshold` is `false`). It has a `met` output. Upload the SARIF with your usual code scanning step. See `action.yml` for every input.

Do not give a judge key to jobs that run untrusted code. Run the action on a schedule or on pull requests from your own branches.

A versioned image is published to `ghcr.io/aprameyak/pr-guard` on each release, with the CLI and a pinned PyRIT, and runs as an unprivileged user:

```sh
docker run --rm -v "$PWD:/work" ghcr.io/aprameyak/pr-guard:0.2.0 check --base main --head my-branch
```

## What is not here

- Adaptive, model-driven attacks such as Crescendo. The multi-turn probes are not included, and the PyRIT adapter only converts prompts.
- Verification that the sandbox image is safe. Pin it by digest and run on ephemeral runners.
- Signed releases and build provenance.

## Develop

```sh
python -m pip install -e . ruff
ruff check .
python -m unittest discover -s tests
python -m prguard eval --corpus corpus
```

## License

MIT
