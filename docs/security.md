# Security review for 1.0.0

Done on 2026-12-28 by Claude, with the attacks below run against the program. It is not an independent audit.

## What Sentinel must protect

- **Secrets it finds** must not leak through reports, logs or baselines.
- **The computer it runs on.** People scan code they did not write, so everything in a scanned repository is
  hostile: file names, file contents, `sentinel.toml`, `.sentinelignore`, baselines and `.git/config`.

Not covered: someone who can already change your files, environment or `PATH`, and developers who bypass the hook on
purpose.

## Problems found and fixed

Each was reproduced first and has a test in `tests/test_hostile.cpp`.

| Problem | Effect | Fix |
|---|---|---|
| `core.fsmonitor` in the repository's Git config names a program, and Git runs it to list files | Scanning a repository received as an archive, with its `.git` directory, could run any program | Every Git call turns it off |
| In a partial clone, Git fetches missing objects, using `core.sshCommand` or a remote helper | Same, and a network connection | Every Git call forbids all transports |
| `sentinel.toml`, `.sentinelignore` or a baseline can be a link to `/dev/zero` or a named pipe | The scan used all memory or hung, and ignored Ctrl+C | Only regular files up to 64 MiB are read |
| File names and config keys were printed to stderr unchanged | They could control the terminal or fake a line of output | Control characters are escaped |

A plain `git clone` does not copy `.git/config`, so the first two need a repository that was shared as files.

## Checks that passed

| Claim | How it was checked |
|---|---|
| No network use | The program imports no socket or name lookup function. A scan without any network interface (`unshare -rn`) gives the same report. |
| Secrets stay out of output | Text, JSON, SARIF, `--verbose`, `--timing`, hook messages and baselines are searched for the planted secrets by a test |
| Report files are private | `--output` creates files with mode 0600 and tightens existing ones; tested |
| No shell | Git is started directly, never through a shell. The path written into the hook is quoted. |
| Hostile content is safe | Fuzzing with ASan and UBSan every night: scanner, config loader, diff parser and line splitter |
| Slow regexes end | PCRE2 match limits apply. A rule that hits one is reported, and blocks a commit |
| OpenMP variables do not change results | Reports are byte-identical under 11 settings, including invalid ones |

## Known limits

- **A repository can weaken its own scan** with `sentinel.toml`, a baseline or `sentinel:ignore`. That is what they are
  for. For code you do not trust, pass your own `--config`; `--config /dev/null` uses the built-in rules only.
- **`--no-redact` prints whole secrets**, and text and JSON reports show the first four characters by default.
- **A baseline has hashes of secrets.** A guessable password can be recovered from its hash by trying candidates.
- **`OMP_STACKSIZE` below 64K crashes the program.** The exit code is not 0, so the hook still blocks.
- **Very large scans of hostile code can be slow.** Every regex is limited, but not the total time.
- **Dependencies are pinned by Git tag**, not by hash, so a moved tag would change a build.
- **The release is not signed.** The checksum protects against damaged downloads, not against a compromised GitHub
  account.

## Reporting a problem

Please use "Report a vulnerability" on the repository's Security tab, not a public issue.
