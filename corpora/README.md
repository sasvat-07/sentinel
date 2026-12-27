# Accuracy corpora

`manifest.toml` pins the public repositories used to measure accuracy. Only commit ids and labels
are stored here, never the code. `scripts/score.py` downloads the repositories and scores Sentinel.

| Role | Meaning |
|---|---|
| `tune` | Labeled. May be inspected while improving rules. |
| `clean` | No real secrets expected; every blocking finding is a false alarm. May be inspected. |
| `clean-heldout` | Same, but measured only after tuning is finished. |
| `heldout` | Labeled by a person, independently of Sentinel's output. Never used for tuning. |

Label files are CSV with `file,line,kind`. A line that is not listed is not a secret.

## How `leaky-repo` was labeled

[leaky-repo](https://github.com/Plazmaz/leaky-repo) is a scanner benchmark with planted dummy
credentials. Its own list only counts risky lines per file, so the line labels here are ours. They
were drafted by Claude and still need human review. Choices worth checking:

- Password hashes and both halves of an AWS key pair count as secrets.
- Weak or literal passwords (`password`, `ExamplePas123`) count as secrets where the file format
  makes them the live password.
- A private key counts once, at its header line.

## Labeling the held-out repository

`wrongsecrets` has no labels yet, so `score.py --heldout` skips it. To add them, work from a list
that does not come from Sentinel. After `score.py` has the repository, or in any clone at the pinned
commit, this lists about 835 candidate lines:

```bash
git grep -IniE 'passw|secret *[=:]|token *[=:]|api_?key|private key|credential' -- . \
  ':!*.md' ':!*.adoc' ':!*.html' ':!*.lock' ':!*package-lock.json' ':!*.svg' ':!*.js.map'
```

Save the real secrets as `corpora/wrongsecrets.csv` and add `labels = "wrongsecrets.csv"` to its entry
in `manifest.toml`.

## Results

`history.csv` holds every recorded run, including the bad ones. Read it with care:

- The synthetic corpus and the rules were written together, so its scores are optimistic. The
  held-out seed changes the values, not the kinds of line.
- The held-out clean repositories were measured twice. The first run found 132 false alarms, so more
  repositories were added for tuning, and the second run found 10. Only counts per rule were looked
  at, not the lines themselves.
- "Clean" repositories may contain real or sample passwords, for example in documentation. These
  count as false alarms.
