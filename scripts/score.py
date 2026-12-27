#!/usr/bin/env python3
"""Score Sentinel's accuracy against labeled corpora.

A finding counts only if it would fail a scan under the default policy. A labeled line is found if
any such finding is on it; a finding on an unlabeled line is a false positive.

    scripts/score.py --binary build/release/sentinel                 # tuning corpora
    scripts/score.py --binary build/release/sentinel --heldout       # final, after tuning
"""

from __future__ import annotations

import argparse
import csv
import json
import subprocess
import sys
import tempfile
import tomllib
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CORPORA = ROOT / "corpora"
SYNTHETIC = {"tune": 1, "heldout": 90210}  # generator seeds


def fetch(entry: dict, cache: Path) -> Path:
    path = cache / f"{entry['name']}-{entry['commit'][:12]}"
    if not (path / ".fetched").exists():
        path.mkdir(parents=True, exist_ok=True)
        git = ["git", "-C", str(path), "-c", "advice.detachedHead=false"]
        subprocess.run([*git, "init", "-q"], check=True)
        subprocess.run([*git, "fetch", "-q", "--depth", "1", entry["url"], entry["commit"]], check=True)
        subprocess.run([*git, "checkout", "-q", "FETCH_HEAD"], check=True)
        (path / ".git" / "info" / "exclude").write_text(".fetched\n")
        (path / ".fetched").touch()
    return path


def scan(binary: str, tree: Path) -> dict:
    # An empty config directory keeps the user's own settings out of the measurement.
    with tempfile.TemporaryDirectory() as empty:
        res = subprocess.run(
            [binary, "scan", str(tree), "--format", "json", "--config", "/dev/null"],
            capture_output=True,
            env={"PATH": "/usr/bin:/bin", "XDG_CONFIG_HOME": empty},
        )
    if res.returncode not in (0, 1):
        sys.exit(f"scan of {tree} failed: {res.stderr.decode(errors='replace')}")
    return json.loads(res.stdout)


def count_lines(tree: Path) -> int:
    total = 0
    for p in tree.rglob("*"):
        if p.is_file() and not p.is_symlink() and ".git" not in p.relative_to(tree).parts:
            data = p.read_bytes()
            if b"\0" not in data[:8192] and len(data) <= 10 * 1024 * 1024:
                total += data.count(b"\n")
    return total


def read_labels(path: Path) -> dict[tuple[str, int], str]:
    with open(path, newline="", encoding="utf-8") as f:
        return {(r["file"], int(r["line"])): r["kind"] for r in csv.DictReader(f)}


def score(name: str, role: str, tree: Path, labels: dict, binary: str, verbose: bool) -> dict:
    report = scan(binary, tree)
    hits: dict[tuple[str, int], str] = {}
    for f in report["findings"]:
        if f["blocking"]:
            hits.setdefault((f["file"], f["line"]), f["rule_id"])
    tp = [k for k in hits if k in labels]
    fp = [k for k in hits if k not in labels]
    fn = [k for k in labels if k not in hits]
    if verbose:
        for k in sorted(fp):
            print(f"  FP {name}:{k[0]}:{k[1]} {hits[k]}")
        for k in sorted(fn):
            print(f"  FN {name}:{k[0]}:{k[1]} {labels[k]}")
    return {
        "corpus": name, "role": role, "tp": len(tp), "fp": len(fp), "fn": len(fn),
        "lines": count_lines(tree),
        "rules": Counter((hits[k], k in labels) for k in hits),
        "kinds": Counter((labels[k], k in hits) for k in labels),
    }


def ratios(tp: int, fp: int, fn: int) -> tuple[str, str, str]:
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    f1 = 2 * p * r / (p + r) if p and r else None
    return tuple("-" if x is None else f"{x:.3f}" for x in (p, r, f1))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--binary", default=str(ROOT / "build/release/sentinel"))
    ap.add_argument("--heldout", action="store_true", help="score the held-out corpora instead")
    ap.add_argument("--cache", type=Path, default=Path.home() / ".cache/sentinel-corpora")
    ap.add_argument("--verbose", action="store_true", help="list every false positive and miss")
    ap.add_argument("--by-rule", action="store_true", help="also print results per rule and per kind")
    ap.add_argument("--record", metavar="NOTE", help="append the results to corpora/history.csv")
    args = ap.parse_args()

    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        role = "heldout" if args.heldout else "tune"
        subprocess.run(
            [sys.executable, str(ROOT / "scripts/generate_labeled_corpus.py"), "--out", tmp,
             "--seed", str(SYNTHETIC[role])], check=True, stdout=subprocess.DEVNULL)
        rows.append(score("synthetic", role, Path(tmp) / "tree", read_labels(Path(tmp) / "labels.csv"),
                          args.binary, args.verbose))
    wanted = {"heldout", "clean-heldout"} if args.heldout else {"tune", "clean"}
    for entry in tomllib.loads((CORPORA / "manifest.toml").read_text())["corpus"]:
        if entry["role"] not in wanted:
            continue
        if "clean" not in entry["role"] and "labels" not in entry:
            print(f"skipping {entry['name']}: not labeled yet", file=sys.stderr)
            continue
        labels = read_labels(CORPORA / entry["labels"]) if "labels" in entry else {}
        rows.append(score(entry["name"], entry["role"], fetch(entry, args.cache), labels,
                          args.binary, args.verbose))

    print(f"{'corpus':<14}{'role':<15}{'TP':>5}{'FP':>5}{'FN':>5}{'prec':>8}{'recall':>8}{'F1':>8}{'FP/kLOC':>9}")
    for r in rows:
        p, rec, f1 = ratios(r["tp"], r["fp"], r["fn"])
        r.update(precision=p, recall=rec, f1=f1, fp_per_kloc=f"{1000 * r['fp'] / max(r['lines'], 1):.4f}")
        print(f"{r['corpus']:<14}{r['role']:<15}{r['tp']:>5}{r['fp']:>5}{r['fn']:>5}{p:>8}{rec:>8}{f1:>8}{r['fp_per_kloc']:>9}")

    if args.by_rule:
        rules, kinds = sum((r["rules"] for r in rows), Counter()), sum((r["kinds"] for r in rows), Counter())
        print("\nrule                            TP   FP")
        for rule in sorted({k for k, _ in rules}):
            print(f"{rule:<30}{rules[rule, True]:>4}{rules[rule, False]:>5}")
        print("\nkind               found missed")
        for kind in sorted({k for k, _ in kinds}):
            print(f"{kind:<18}{kinds[kind, True]:>6}{kinds[kind, False]:>7}")

    if args.record:
        path = CORPORA / "history.csv"
        fields = ["note", "corpus", "role", "tp", "fp", "fn", "precision", "recall", "f1", "fp_per_kloc"]
        new = not path.exists()
        with open(path, "a", newline="", encoding="utf-8") as f:
            out = csv.DictWriter(f, fields, extrasaction="ignore", lineterminator="\n")
            if new:
                out.writeheader()
            for r in rows:
                out.writerow({"note": args.record, **r})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
