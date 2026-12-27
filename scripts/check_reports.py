#!/usr/bin/env python3
"""Validate Sentinel's JSON and SARIF reports, and check accuracy has not dropped.

    scripts/check_reports.py --binary build/release/sentinel --sarif-schema sarif-schema-2.1.0.json

Uses only the generated corpus, so it needs no network. Requires the jsonschema package.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import jsonschema

import score

MIN_PRECISION = MIN_RECALL = 0.90


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--binary", default=str(score.ROOT / "build/release/sentinel"))
    ap.add_argument("--sarif-schema", type=Path, required=True)
    args = ap.parse_args()
    ok = True

    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run([sys.executable, str(score.ROOT / "scripts/generate_labeled_corpus.py"), "--out", tmp],
                       check=True)
        tree = Path(tmp) / "tree"
        labels = score.read_labels(Path(tmp) / "labels.csv")

        for fmt, schema in (("json", score.ROOT / "schemas/report.schema.json"), ("sarif", args.sarif_schema)):
            res = subprocess.run([args.binary, "scan", str(tree), "--format", fmt, "--config", "/dev/null"],
                                 capture_output=True)
            report, spec = json.loads(res.stdout), json.loads(schema.read_text())
            errors = list(jsonschema.validators.validator_for(spec)(spec).iter_errors(report))
            results = report["findings"] if fmt == "json" else report["runs"][0]["results"]
            print(f"{fmt}: {len(results)} results, {len(errors)} schema errors")
            for e in errors[:5]:
                print(f"  {e.json_path}: {e.message[:200]}")
            ok &= not errors and len(results) > 0

        r = score.score("synthetic", "tune", tree, labels, args.binary, verbose=False)
    precision, recall = r["tp"] / max(r["tp"] + r["fp"], 1), r["tp"] / max(r["tp"] + r["fn"], 1)
    print(f"synthetic corpus: precision {precision:.3f}, recall {recall:.3f}")
    ok &= precision >= MIN_PRECISION and recall >= MIN_RECALL
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
