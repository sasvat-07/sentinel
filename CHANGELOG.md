# Changelog

## 1.0.0 - unreleased

First release.

- `sentinel scan` finds hardcoded secrets with 79 rules and an entropy check, using all processor cores.
- `sentinel scan --staged` and `sentinel hook install` block commits that add secrets.
- Severity and confidence decide what blocks. Placeholders, test files and comments count for less.
- Baselines, allowlists and `sentinel:ignore` comments for findings that are already known or accepted.
- Text, JSON and SARIF reports. Secrets are shortened in text and JSON, and left out of SARIF.
- `install.sh` installs, upgrades and removes Sentinel on 64-bit Intel/AMD Linux.
- Settings and rules in `sentinel.toml`; `sentinel config` shows what applies and where it comes from.
