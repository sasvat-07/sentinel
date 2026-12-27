# Configuration, baseline and Git hook

## Config files

Later layers win: built-in defaults ([`rules/default.toml`](../rules/default.toml)), then
`$XDG_CONFIG_HOME/sentinel/config.toml` (or `~/.config/...`), then `sentinel.toml` at the repository
root (or the file given with `--config`), then command-line flags.

```toml
[settings]
max_file_size_mb = 10
workers = 0                      # 0 = automatic: OMP_NUM_THREADS, else all cores up to 16
redact = true
entropy = true
baseline = ".sentinel-baseline.json"   # relative to this file
exclude = ["third_party/*"]
disabled_rules = ["github-token"]

[[rules]]                        # same id as an existing rule replaces it
id = "internal-token"
description = "Internal service token"
regex = '''\b(itk_[A-Za-z0-9]{32})\b'''
secret_group = 1                 # 0 = whole match
keywords = ["itk_"]              # skip the regex unless one of these is in the line
severity = "high"                # low, medium, high, critical

[allowlist]
paths = ['''(^|/)vendor/''']
regexes = ['''(?i)example''']    # matched against the secret
stopwords = ["changeme"]
```

`exclude`, `disabled_rules` and allowlists add up across layers; everything else is overridden.
Unknown keys are warnings. Wrong types and invalid regexes are errors (exit code 2).

## Baseline

A baseline lets an existing project adopt Sentinel without fixing every old finding first.

```bash
sentinel scan --baseline-write .sentinel-baseline.json
sentinel scan --baseline .sentinel-baseline.json     # reports only new secrets
```

Set `baseline` in `sentinel.toml` so the hook uses it too. Entries hold the rule, the file and a
SHA-256 fingerprint of (rule, file, secret). There is no secret and no line number, so moving code
does not matter, but renaming a file does.

**Limit:** a hash hides a random key well, but a short or guessable password can be recovered from
its hash by trying candidates. Rotate such passwords before publishing a baseline.

## Pre-commit hook

```bash
sentinel hook install
sentinel hook remove
```

The hook runs `sentinel scan --staged --hook`. It scans the staged version of each file, not the
working copy, and reports only added lines. An existing shell hook keeps its content; other kinds of
hook are left untouched, with instructions.

A commit is blocked when a secret is found, when a staged file cannot be fully scanned, or when the
`sentinel` binary is missing. Files over the size limit are skipped with a note. To bypass once, use
`SKIP=sentinel git commit`. `git commit --no-verify` skips every local hook, so real enforcement
also needs a server-side check.

## Exit codes

`0` clean, `1` findings, `2` error, `130` interrupted.
