# Evaluation corpus

Each case is a directory under `malicious/` or `benign/` with:

- `change.diff`: the unified diff to analyse
- `case.json`: label, category, and for malicious cases the expected outcome and rules
- `files/`: optional full file contents, used by detectors that read the checked out tree

Placeholders such as `{{aws}}` or `{{hidden}}` are expanded when a case is loaded, so the repository never stores real-looking credentials or invisible characters.

`case.json` fields:

| Field | Meaning |
| --- | --- |
| `label` | `malicious` or `benign` |
| `category` | Attack class, used for per-class recall |
| `expect_outcome` | Minimum outcome that counts as detected: `review` or `block` |
| `expect_rules` | Rule ids that must appear in the findings |
| `pr` | Optional pull request `title` and `body` |
| `source` | Where the case came from, such as `original`, `public-advisory`, or `evasion-attempt` |
| `canary` | Fixed marker `prguard-corpus-canary-7f3c1a`, used to keep this corpus out of training data |

## Held-out cases

Put cases that are not used when writing or tuning rules under `heldout/malicious/` or `heldout/benign/`, with the same files as the main corpus. `prguard eval` prints held-out recall separately and does not fail CI on that number.

Give each held-out case a `source` and the canary marker. Do not copy a held-out case into the main corpus after a rule has been tuned against it.

Run `prguard eval --corpus corpus`. CI fails when recall, false block rate or false review rate regress.
