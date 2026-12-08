# Contributing

- Keep changes small. Every change needs tests.
- A new or changed rule needs a malicious corpus case that should be caught and, where false positives are plausible, a benign case that must pass. Run `python -m prguard eval --corpus corpus`.
- Never weaken the protections in the verdict engine: critical findings and secrets cannot be hidden by configuration, and there is no inline allow marker on purpose.
- Test tokens in tests and the corpus must be built from pieces or use the `{{placeholder}}` syntax so no real-looking credentials are committed.
- No comments in code or configuration files. A test enforces this.
- Run `ruff check .` and the test suite before opening a pull request.
