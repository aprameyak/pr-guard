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

Run `prguard eval --corpus corpus`. CI fails when recall, false block rate or false review rate regress.
