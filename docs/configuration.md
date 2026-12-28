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
fail_on = "medium"               # lowest severity that fails a scan
min_confidence = 0.5             # lowest confidence that fails a scan
exclude = ["third_party/*"]
disabled_rules = ["github-token"]

[[rules]]                        # same id as an existing rule replaces it
id = "internal-token"
description = "Internal service token"
regex = '''\b(itk_[A-Za-z0-9]{32})\b'''
secret_group = 1                 # 0 = whole match
keywords = ["itk_"]              # skip the regex unless one of these is in the line
severity = "high"                # low, medium, high, critical
confidence = 1.0                 # starting confidence, see below
tags = ["internal"]              # "generic" = relies on the variable name; gives way to other rules
allowlist = { paths = ['^legacy/'], regexes = ['^itk_test'] }   # for this rule only

[allowlist]
paths = ['''(^|/)vendor/''']
regexes = ['''(?i)example''']    # matched against the secret
stopwords = ["changeme"]
```

`exclude`, `disabled_rules` and allowlists add up across layers; everything else is overridden.
Unknown keys are warnings. Wrong types and invalid regexes are errors (exit code 2).

`sentinel config [PATH]` checks the config files for a path and shows the resulting settings, with the file each one
comes from. `sentinel rules lint [FILE...]` checks rules for mistakes. Without a file it checks the built-in ones.

## What blocks a commit

Every finding has a severity (how bad a leak would be) and a confidence from 0 to 1 (how likely it is
to be a real secret). A scan fails only if a finding reaches both `fail_on` and `min_confidence`.
Weaker findings are still listed, marked "not blocking". The flags `--fail-on` and
`--min-confidence` override the config.

Confidence starts at the rule's value (1.0 for most provider formats, 0.6 for generic and entropy
matches) and is adjusted by context:

| Context | Confidence |
|---|---|
| Placeholder (`changeme`, `<token>`) or reference (`${VAR}`, `os.getenv(...)`) | 0.1 |
| Unquoted value in a source file, which is an expression (generic rules) | 0.1 |
| Digest, UUID, URL path, public key, plain words, or a name such as `token_url` | 0.3 |
| Database URL for localhost, or whose password equals the user name | 0.3 |
| Quoted value assigned to a secret-like name | +0.1 |
| Test, fixture, example or documentation path | -0.3 |
| Commented-out line | -0.2 |

To accept one line, add `sentinel:ignore` to it, for example in a comment. The number of ignored
findings is shown in the summary.

**Limits:** words are accepted as passwords but not as tokens. Entropy alone does not look inside
string literals over 1024 characters. A secret passed to a function with no telling name, such as
`connect("user", "...")`, is found only if it looks random.

## Reports

`--format text`, `json` ([schema](../schemas/report.schema.json)) or `sarif` (2.1.0, for code
scanning tools). `--output FILE` writes a file only you can read. SARIF never contains the secret;
text and JSON show its first characters unless `--no-redact` is given.

## Baseline

A baseline lets an existing project adopt Sentinel without fixing every old finding first.

```bash
sentinel scan --baseline-write .sentinel-baseline.json
sentinel scan --baseline .sentinel-baseline.json     # reports only new secrets
```

Set `baseline` in `sentinel.toml` so the hook uses it too. Entries hold the rule, the file and a
SHA-256 fingerprint of (rule, file, secret). There is no secret and no line number, so moving code
does not matter, but renaming a file does. A full scan lists entries that no longer match, so you can
write a fresh baseline.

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

`0` nothing blocking, `1` blocking findings, `2` error, `130` interrupted.
