# ADR-003: Git Subprocess Access

- **Status:** Accepted
- **Date:** 2026-12-20
- **Decision:** Invoke `git` directly via `posix_spawn` with pipes and `-z` NUL-delimited output. Never use `system()`, `popen()`, or an intermediate shell.

## Rationale

- **Security:** Bypassing `/bin/sh` eliminates command-injection risks from untrusted repository paths, filenames, or CLI arguments.
- **Correctness:** `-z` output handles filenames containing spaces, quotes, newlines, and non-ASCII bytes without escaping bugs.
- **Performance:** Zero shell startup overhead and direct streaming from the child's stdout pipe into a C++ buffer.
- **Portability (Linux-first):** `posix_spawn` avoids duplicating the parent process's entire page table during high-RSS scans compared to raw `fork()`.

## Consequences

- All git operations live under `git/subprocess.{hpp,cpp}` (and Phase 2 `git_utils`), returning `Result<CommandOutput>` with exit status, stdout, and stderr.
- In Phase 1, file discovery uses `git ls-files -z --cached --others --exclude-standard` inside git repositories so `.gitignore` is honored without maintaining a custom parser.
- In Phase 2, staged scanning and hook path resolution reuse the same `posix_spawn` helper (`git rev-parse`, `git diff --cached -z`, `git show :<path>`).
