# User guide

Sentinel finds API keys, passwords, private keys and other credentials in files, and can stop you from committing
them.

- [Install](#install)
- [First scan](#first-scan)
- [Block commits that add secrets](#block-commits-that-add-secrets)
- [Start using it in an existing project](#start-using-it-in-an-existing-project)
- [Deal with false alarms](#deal-with-false-alarms)
- [Run it in CI](#run-it-in-ci)
- [What it does not do](#what-it-does-not-do)
- [Questions](#questions)

All settings are in [configuration.md](configuration.md), and all options in `sentinel scan --help` and
`man sentinel`.

## Install

Sentinel runs on Linux and needs Git for commit checks. The release is built for x86-64 and needs glibc 2.35 or
newer: Debian 12, Ubuntu 22.04, Fedora 36 or later. It also runs on RHEL 9 and AlmaLinux 9. Alpine is not supported.

```bash
curl -fsSL https://raw.githubusercontent.com/sasvat-07/sentinel/main/install.sh | sh
```

This downloads the latest release, verifies its checksum and installs it in `~/.local`, without `sudo`. It does not
change your shell settings or add Git hooks. It says so if `~/.local/bin` is missing from your `PATH`. Run it again to
upgrade.

To read the script first, download it and run `sh install.sh`. Other uses:

```bash
curl -fsSL https://raw.githubusercontent.com/sasvat-07/sentinel/main/install.sh | VERSION=1.0.0 sh
curl -fsSL https://raw.githubusercontent.com/sasvat-07/sentinel/main/install.sh | sudo PREFIX=/usr/local sh
curl -fsSL https://raw.githubusercontent.com/sasvat-07/sentinel/main/install.sh | sh -s -- --uninstall
```

Before uninstalling, run `sentinel hook remove` in the repositories that use the hook. Otherwise it blocks their
commits, because it cannot scan them.

The man page and the completions for bash (with the `bash-completion` package) and fish work right away. For zsh, add
this to `~/.zshrc` before `compinit`:
`fpath=(~/.local/share/zsh/site-functions $fpath)`.

**By hand:**

```bash
VERSION=1.0.0
FILE=sentinel-$VERSION-linux-x86_64.tar.gz
curl -fLO https://github.com/sasvat-07/sentinel/releases/download/v$VERSION/$FILE
curl -fLO https://github.com/sasvat-07/sentinel/releases/download/v$VERSION/$FILE.sha256
sha256sum --check $FILE.sha256
mkdir -p ~/.local && tar -xzf $FILE -C ~/.local --strip-components=1
sentinel --version
```

**From source**, with CMake 3.25, Ninja, Git and GCC 12 or newer:

```bash
cmake --preset release && cmake --build --preset release
cmake --install build/release --component sentinel --prefix ~/.local
```

## First scan

```bash
sentinel scan            # this directory
sentinel scan src/app.py
```

```text
SECRETS (1)

  SEVERITY  CONFIDENCE  RULE               SECRET    LOCATION
  critical  1.00        aws-access-key-id  AKIA****  settings.py:2:8

NOT BLOCKING (1)

  SEVERITY  CONFIDENCE  RULE              SECRET    LOCATION
  medium    0.40        generic-password  gRX7****  tests/test_login.py:2:17

Found 1 secret: 1 critical (4 files scanned).
1 weaker match does not block: low confidence or severity.
```

| Column | Meaning |
|---|---|
| Severity | How bad a leak would be |
| Confidence | How likely it is to be a real secret, from 0 to 1 |
| Rule | What kind of secret it looks like |
| Secret | Its first four characters |
| Location | File, line and column |

Findings under "NOT BLOCKING" are probably harmless and do not fail the scan. `--verbose` adds how random each secret
looks (entropy) and its fingerprint. For scripts, use `--format json`; the text layout may change.

If the secret is real, **replace it at the provider first**. Removing it from the file is not enough once it was
pushed or shared. Then load it from the environment or a secret manager.

## Block commits that add secrets

```bash
cd your-project
sentinel hook install
```

From now on `git commit` scans the lines you are adding and stops if it finds a secret. It takes about 20 ms for a
small commit. An existing shell hook keeps working, and `sentinel hook remove` undoes the installation.

If your team uses [pre-commit](https://pre-commit.com), install Sentinel and add this instead:

```yaml
repos:
  - repo: https://github.com/sasvat-07/sentinel
    rev: v1.0.0
    hooks:
      - id: sentinel
```

This hook looks at staged changes only, so `pre-commit run --all-files` in CI checks nothing. Use `sentinel scan`
there.

To commit anyway, once: `SKIP=sentinel git commit`.

## Start using it in an existing project

Old findings need not stop you. Record them in a baseline, and Sentinel reports only new ones:

```bash
sentinel scan                                            # look at what is there
sentinel scan --baseline-write .sentinel-baseline.json   # accept it for now
```

```toml
# sentinel.toml
[settings]
baseline = ".sentinel-baseline.json"
```

Commit both files. The baseline holds hashes, not secrets, but read
[its limits](configuration.md#baseline) before publishing one: a guessable password can be recovered from its hash.
Work through the old findings over time, then write the baseline again.

## Deal with false alarms

From the narrowest to the widest:

| To accept | Do this |
|---|---|
| One line | Add a `sentinel:ignore` comment to it |
| Everything found today | Write a baseline |
| Some paths or values, for one rule | `allowlist` of a rule with the same id in `sentinel.toml` |
| Some paths or values, for all rules | `[allowlist]` in `sentinel.toml` |
| A rule | `disabled_rules` |
| Unlikely matches | Raise `min_confidence` or `fail_on` |
| All random-looking strings without a known format | `entropy = false` |

`sentinel config` shows the settings that apply and the file each one comes from.

## Run it in CI

A local hook can be skipped, so check again on the server. For GitHub Actions:

```yaml
name: Secrets
on: [push, pull_request]
permissions:
  contents: read
jobs:
  sentinel:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4
      - name: Install Sentinel
        env:
          VERSION: 1.0.0
        run: |
          file=sentinel-$VERSION-linux-x86_64.tar.gz
          cd "$RUNNER_TEMP"
          curl -fsSLO "https://github.com/sasvat-07/sentinel/releases/download/v$VERSION/$file"
          curl -fsSLO "https://github.com/sasvat-07/sentinel/releases/download/v$VERSION/$file.sha256"
          sha256sum --check "$file.sha256"
          mkdir sentinel && tar -xzf "$file" -C sentinel --strip-components=1
          echo "$RUNNER_TEMP/sentinel/bin" >> "$GITHUB_PATH"
      - run: sentinel scan --strict
```

To show findings in GitHub's code scanning, use `sentinel scan --format sarif --output sentinel.sarif` and upload the
file with `github/codeql-action/upload-sarif`.

The exit code is 0 if nothing blocks, 1 if something does, 2 for an error and 130 if interrupted.

## What it does not do

- **It cannot enforce anything on a developer's machine.** `git commit --no-verify` skips every hook.
- **It does not scan Git history**, only current files or staged changes.
- **It does not check whether a key still works**, and never uses the network.
- **It misses some secrets.** A password that looks like an ordinary word, in a place with no telling name, cannot be
  recognized. See the [accuracy report](https://github.com/sasvat-07/sentinel/blob/main/docs/reports/accuracy.md).
- **It skips** binary files, files over 10 MiB (`max_file_size_mb`), symbolic links, and secrets that are encoded or
  inside archives.
- **A repository can configure its own scan.** Its `sentinel.toml` can turn rules off. When you scan code you do not
  trust, use your own file with `--config`, and look for `sentinel:ignore` comments, which are counted in the summary.

## Questions

**The hook says that sentinel was not found.** The binary was moved or removed. Install it again and run
`sentinel hook install`, or bypass it once with `SKIP=sentinel git commit`.

**It says there is nothing to scan.** Inside a Git repository, Sentinel skips files that Git ignores. Name a file
directly to scan it anyway.

**Why did it not report my test key?** Placeholders and values in test or documentation paths get a low confidence.
They are listed under "NOT BLOCKING". To make them block, use `--min-confidence 0`.

**Can I use it with a repository I do not trust?** Yes, with the limit above. Sentinel does not run anything from the
repository, including commands in its Git config. Details are in the
[security review](https://github.com/sasvat-07/sentinel/blob/main/docs/security.md).

**It crashes with `OMP_STACKSIZE` set.** Values below 64K leave the threads too little memory. Unset it, or use the
default.

**How do I use fewer cores?** `-j 2`, or `workers = 2` in `sentinel.toml`. The result is the same for any number.
