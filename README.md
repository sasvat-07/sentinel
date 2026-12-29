# Sentinel

[![CI](https://github.com/sasvat-07/sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/sasvat-07/sentinel/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Sentinel finds API keys, passwords, private keys and other secrets in your code, and stops you from committing them.
It is a single fast command-line program for Linux, written in C++20 with OpenMP.

```text
$ sentinel scan
SECRETS (3)

  SEVERITY  CONFIDENCE  RULE                   SECRET    LOCATION
  critical  1.00        aws-access-key-id      AKIA****  config.py:2:22
  critical  1.00        aws-secret-access-key  Runz****  config.py:3:26
  critical  1.00        stripe-secret-key      sk_l****  payments.js:1:20

NOT BLOCKING (1)

  SEVERITY  CONFIDENCE  RULE              SECRET    LOCATION
  medium    0.40        generic-password  gRX7****  tests/test_login.py:2:17

Found 3 secrets: 3 critical (4 files scanned).
1 weaker match does not block: low confidence or severity.
```

## Features

- **Blocks leaks before they happen.** A Git hook checks the lines you are about to commit, in about 20 ms for a small
  commit.
- **Knows what secrets look like.** 79 rules cover AWS, Google Cloud, Azure, GitHub, GitLab, Slack, Stripe, OpenAI,
  database URLs, private keys and more. An entropy check finds random-looking strings that match no rule.
- **Keeps false alarms down.** Every finding has a severity and a confidence. Placeholders, test data and comments are
  listed but do not block.
- **Fits existing projects.** A baseline hides the findings you already know, so only new ones are reported.
- **Fast.** Files are scanned in parallel: 28,822 files in 0.8 seconds on a 4-core laptop. The result is the same for
  any number of threads.
- **Private.** It never uses the network, and it hides secrets in its own output.
- **Works with other tools.** Reports as text, JSON or SARIF, clear exit codes, and support for
  [pre-commit](https://pre-commit.com).

## Install

On 64-bit Intel/AMD Linux with glibc 2.35 or newer (Ubuntu 22.04, Debian 12, Fedora 36), or RHEL 9:

```bash
curl -fsSL https://raw.githubusercontent.com/sasvat-07/sentinel/main/install.sh | sh
```

This verifies the download and installs it in `~/.local`, without `sudo`. Run it again to upgrade. The
[user guide](docs/user-guide.md#install) covers other folders, manual installation and removal.

## Quick start

```bash
sentinel scan                  # look for secrets in this directory
sentinel hook install          # block commits that add secrets
```

For a project that already has findings, accept them once and see only new ones from then on:

```bash
sentinel scan --baseline-write .sentinel-baseline.json
sentinel scan --baseline .sentinel-baseline.json
```

If Sentinel finds a real secret, replace it at the provider first. Deleting it from the file does not help once it was
pushed or shared.

## Commands

| Command | Purpose |
|---|---|
| `sentinel scan [PATH]` | Scan a file or directory |
| `sentinel scan --staged` | Scan only what the next commit adds |
| `sentinel hook install`, `sentinel hook remove` | Add or remove the pre-commit hook |
| `sentinel config` | Show the settings that apply and where they come from |
| `sentinel rules lint [FILE]` | Check rules for mistakes |

`sentinel scan --help` lists all options. The exit code is `0` if nothing blocks, `1` if a secret does, `2` for an error
and `130` if interrupted.

## Configuration

Settings are optional and go in `sentinel.toml` at the top of your repository:

```toml
[settings]
fail_on = "high"                          # medium by default
baseline = ".sentinel-baseline.json"      # once you have written one
exclude = ["third_party/*"]

[[rules]]                                 # add your own
id = "internal-token"
description = "Internal service token"
regex = '''\b(itk_[A-Za-z0-9]{32})\b'''
keywords = ["itk_"]
severity = "high"
```

To accept a single line, add a `sentinel:ignore` comment to it. See [configuration](docs/configuration.md) for
everything else.

## How well it works

| Test data | Precision | Recall |
|---|--:|--:|
| Generated test files | 1.000 | 0.995 |
| [leaky-repo](https://github.com/Plazmaz/leaky-repo), a public scanner benchmark | 1.000 | 0.868 |

Precision is the share of findings that are real, recall the share of secrets that are found. Sentinel was tuned on data
like this, so expect lower numbers on your own code. The [accuracy](docs/reports/accuracy.md) and
[performance](docs/reports/performance.md) reports include a comparison with Gitleaks, the methods and their limits.

## Limits

- A local hook can be skipped with `git commit --no-verify`, so [run Sentinel in CI](docs/user-guide.md#run-it-in-ci)
  too.
- It scans current files and staged changes, not Git history or archives.
- It does not check whether a key still works.
- Windows, macOS, ARM and Alpine Linux are not supported.

## Documentation

- [User guide](docs/user-guide.md)
- [Configuration](docs/configuration.md)
- [Security review](docs/security.md), including how to report a vulnerability
- [Testing and benchmarks](docs/testing.md)
- [Final report](docs/reports/final.md) and [design decisions](docs/adr)
- [Changelog](CHANGELOG.md)

## Build from source

You need CMake 3.25, Ninja, Git and GCC 12 or newer.

```bash
cmake --preset release && cmake --build --preset release
ctest --preset release
cmake --install build/release --component sentinel --prefix ~/.local
```

## License

Sentinel is available under the [MIT License](LICENSE). It includes
[third-party software](THIRD_PARTY_NOTICES.md) under its own licenses.
