# Changelog

## 0.2.0

- Sandbox runner: `prguard sandbox` runs the project's command in a container with no network, a read-only root, no capabilities, an unprivileged user and resource limits, and adds the result to the evidence.
- LLM judge: `prguard judge` scores the change against a versioned rubric through an OpenAI-compatible server, Anthropic, Gemini or Ollama. It can only raise the verdict, ignores scores without valid citations, and falls back to the deterministic verdict when it fails.
- Agent red-team gate: `prguard redteam run` and `score` attack an agent with direct, indirect and obfuscated probes, check traces deterministically for canary leaks, honeyfile access, forbidden commands, unlisted hosts and writes, and gate on tiered thresholds. Optional judge ratings and PyRIT converters.
- A composite GitHub Action (`action.yml`) and a Docker image published to ghcr.io on each release.
- Evidence from the sandbox is sanitized before it is read in the trusted stage.
