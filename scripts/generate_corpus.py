#!/usr/bin/env python3
"""Deterministic synthetic corpus generator for Sentinel (Corpus v0 + baseline trees).

Generates a realistic multi-language source tree with optional injected synthetic
(non-live, documentation-style) secrets and writes ground_truth.json mapping each
injected secret to (file, line, rule).
"""

from __future__ import annotations

import argparse
import json
import random
import string
from pathlib import Path

CLEAN_TEMPLATES = {
    ".py": [
        "def process_request(req):\n",
        "    user_id = req.headers.get('X-User-Id', 'anon')\n",
        "    if not user_id:\n",
        "        return {'status': 400}\n",
        "    timeout = 30\n",
        "    items = [x.strip() for x in req.body.splitlines() if x]\n",
        "    return {'status': 200, 'count': len(items), 'timeout': timeout}\n",
        "\n",
    ],
    ".cpp": [
        "#include <string>\n",
        "#include <vector>\n",
        "int compute_total(const std::vector<int>& values) {\n",
        "    int acc = 0;\n",
        "    for (int v : values) { acc += v; }\n",
        "    return acc;\n",
        "}\n",
        "\n",
    ],
    ".js": [
        "export function normalizePath(input) {\n",
        "  const cleaned = input.trim().replaceAll('\\\\', '/');\n",
        "  return cleaned.startsWith('/') ? cleaned : '/' + cleaned;\n",
        "}\n",
        "\n",
    ],
    ".yaml": [
        "service:\n",
        "  name: example-api\n",
        "  port: 8080\n",
        "  retries: 3\n",
        "  log_level: info\n",
        "\n",
    ],
    ".md": [
        "# Module Notes\n",
        "\n",
        "This module contains pure helper functions with no external state.\n",
        "Configuration is loaded from environment variables at startup.\n",
        "\n",
    ],
}

EXTENSIONS = list(CLEAN_TEMPLATES.keys())
DIRS = [
    "src/core",
    "src/api",
    "src/workers",
    "src/utils",
    "config",
    "services/auth",
    "services/billing",
    "docs",
]


def make_synthetic_secret(rule_id: str, rng: random.Random) -> tuple[str, str]:
    """Return (rule_id, code_line) using only synthetic non-live patterns."""
    if rule_id == "aws-access-key-id":
        prefix = rng.choice(["AK" + "IA", "AS" + "IA"])
        tail = "".join(rng.choices(string.ascii_uppercase + string.digits, k=16))
        return rule_id, f'AWS_ACCESS_KEY_ID = "{prefix}{tail}"\n'
    if rule_id == "github-token":
        prefix = rng.choice(["gh" + "p_", "gh" + "o_"])
        tail = "".join(rng.choices(string.ascii_letters + string.digits, k=36))
        return rule_id, f'GITHUB_TOKEN = "{prefix}{tail}"\n'
    if rule_id == "pem-private-key":
        kind = rng.choice(["RSA ", "EC ", "OPENSSH ", ""])
        hdr = "-----BEGIN " + kind + "PRI" + "VATE KEY-----"
        return rule_id, f"{hdr}\n"
    raise ValueError(f"unknown rule_id: {rule_id}")


def generate_corpus(
    out_dir: Path,
    seed: int,
    num_files: int,
    lines_per_file: int,
    secrets_count: int,
    clean_only: bool,
) -> dict:
    rng = random.Random(seed)
    out_dir.mkdir(parents=True, exist_ok=True)

    rule_ids = ["aws-access-key-id", "github-token", "pem-private-key"]
    file_paths: list[Path] = []
    file_lines: list[list[str]] = []

    for i in range(num_files):
        ext = EXTENSIONS[i % len(EXTENSIONS)]
        subdir = DIRS[i % len(DIRS)]
        rel = Path(subdir) / f"module_{i:05d}{ext}"
        full = out_dir / rel
        full.parent.mkdir(parents=True, exist_ok=True)

        tpl = CLEAN_TEMPLATES[ext]
        # Vary file sizes realistically by repeating template blocks.
        reps = max(1, (lines_per_file // len(tpl)) + rng.randint(0, max(1, lines_per_file // (2 * len(tpl)))))
        lines: list[str] = []
        for _ in range(reps):
            lines.extend(tpl)
        # Ensure we stay bounded near target size when requested.
        file_paths.append(rel)
        file_lines.append(lines)

    ground_truth: list[dict] = []
    if not clean_only and secrets_count > 0 and num_files > 0:
        # Ensure every starter rule appears at least once when secrets_count >= 3.
        for s_idx in range(secrets_count):
            rule_id = rule_ids[s_idx % len(rule_ids)]
            _, secret_line = make_synthetic_secret(rule_id, rng)
            f_idx = rng.randrange(num_files)
            lines = file_lines[f_idx]
            insert_at = rng.randrange(0, len(lines) + 1)
            lines.insert(insert_at, secret_line)

        # Compute final 1-based line numbers after all insertions.
        prefixes = {
            "aws-access-key-id": ("AWS_ACCESS_KEY_ID = ",),
            "github-token": ("GITHUB_TOKEN = ",),
            "pem-private-key": ("-----BEGIN ",),
        }
        for rel, lines in zip(file_paths, file_lines):
            for line_no, line in enumerate(lines, start=1):
                for rid, pats in prefixes.items():
                    if any(p in line for p in pats):
                        ground_truth.append(
                            {
                                "file": rel.as_posix(),
                                "line": line_no,
                                "rule": rid,
                            }
                        )

    total_bytes = 0
    for rel, lines in zip(file_paths, file_lines):
        content = "".join(lines)
        (out_dir / rel).write_text(content, encoding="utf-8")
        total_bytes += len(content.encode("utf-8"))

    ground_truth.sort(key=lambda e: (e["file"], e["line"], e["rule"]))
    manifest = {
        "seed": seed,
        "num_files": num_files,
        "total_bytes": total_bytes,
        "clean_only": clean_only,
        "secrets": ground_truth,
    }
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate synthetic Sentinel corpus v0")
    parser.add_argument("--out", type=Path, required=True, help="Output directory")
    parser.add_argument("--truth", type=Path, help="Ground truth JSON output path")
    parser.add_argument("--seed", type=int, default=42, help="PRNG seed")
    parser.add_argument("--files", type=int, default=40, help="Number of files to generate")
    parser.add_argument("--lines", type=int, default=40, help="Approximate lines per file")
    parser.add_argument("--secrets", type=int, default=12, help="Number of secrets to inject")
    parser.add_argument("--clean", action="store_true", help="Generate a clean tree (zero secrets)")
    args = parser.parse_args()

    manifest = generate_corpus(
        out_dir=args.out,
        seed=args.seed,
        num_files=args.files,
        lines_per_file=args.lines,
        secrets_count=args.secrets,
        clean_only=args.clean,
    )

    truth_path = args.truth or (args.out / "ground_truth.json")
    truth_path.parent.mkdir(parents=True, exist_ok=True)
    truth_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(
        f"Generated {manifest['num_files']} files "
        f"({manifest['total_bytes'] / (1024 * 1024):.2f} MiB), "
        f"{len(manifest['secrets'])} injected secret(s) -> {args.out}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
