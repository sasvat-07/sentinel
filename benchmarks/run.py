#!/usr/bin/env python3
"""Run the performance study and write docs/reports/performance.md.

    benchmarks/run.py                     # everything, about 10 minutes
    benchmarks/run.py --only threads,io   # some experiments; the others keep their stored results
    benchmarks/run.py --report-only       # rebuild the report from stored results

Needs the release build with -DSENTINEL_BUILD_BENCHMARKS=ON and the serial build. Setups within an
experiment are interleaved, so slow drift (heat, background load) affects all of them equally.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import score  # noqa: E402

CACHE = Path.home() / ".cache/sentinel-bench"
CORPORA = Path.home() / ".cache/sentinel-corpora"
DATA = ROOT / "docs/reports/data/performance.json"
SENTINEL = ROOT / "build/release/sentinel"
SERIAL = ROOT / "build/serial/sentinel"
STUDY = ROOT / "build/release/loop_study"
REPOS = ["django", "rails", "ansible", "curl", "prometheus", "vue-core", "redis", "vite"]

GITLEAKS_VERSION = "8.30.1"
GITLEAKS_SHA256 = "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"


# ---- set-up

def gitleaks() -> str:
    path = CACHE / f"gitleaks-{GITLEAKS_VERSION}/gitleaks"
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        name = f"gitleaks_{GITLEAKS_VERSION}_linux_x64.tar.gz"
        archive = path.parent / name
        urllib.request.urlretrieve(
            f"https://github.com/gitleaks/gitleaks/releases/download/v{GITLEAKS_VERSION}/{name}", archive)
        if hashlib.sha256(archive.read_bytes()).hexdigest() != GITLEAKS_SHA256:
            sys.exit("gitleaks download does not match its pinned checksum")
        with tarfile.open(archive) as tar:
            tar.extract("gitleaks", path.parent, filter="data")
    return str(path)


def scannable(path: Path) -> bool:
    """The files Sentinel reads: used to give both tools exactly the same input."""
    if path.is_symlink() or path.stat().st_size > 10 * 1024 * 1024:
        return False
    with open(path, "rb") as f:
        return b"\0" not in f.read(8192)


def prepare() -> dict[str, Path]:
    """`real`: pinned open source projects. `synthetic`: generated, evenly sized files."""
    real, synthetic = CACHE / "real-v2", CACHE / "synthetic-v2"
    if not (real / ".done").exists():
        shutil.rmtree(real, ignore_errors=True)
        excluded = {".git", "node_modules", "dist", "vendor", "build", "__pycache__", ".cache"}
        for entry in tomllib.loads((score.CORPORA / "manifest.toml").read_text())["corpus"]:
            if entry["name"] not in REPOS:
                continue
            src = score.fetch(entry, CORPORA)
            for path in src.rglob("*"):
                rel = path.relative_to(src)
                if excluded & set(rel.parts) or rel.name == ".fetched" or not path.is_file():
                    continue
                if scannable(path):
                    dst = real / entry["name"] / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(path, dst)
        # Files skipped for their extension would still be read by other tools.
        report = json.loads(run([str(SENTINEL), "scan", str(real), "--format", "json"]).stdout)
        print("files skipped by extension:", report["stats"]["files_skipped"])
        (real / ".done").touch()
    if not (synthetic / ".done").exists():
        shutil.rmtree(synthetic, ignore_errors=True)
        run([sys.executable, str(ROOT / "scripts/generate_corpus.py"), "--out", str(synthetic), "--seed", "7",
             "--files", "5000", "--lines", "500", "--secrets", "200"], check=True)
        (synthetic / ".done").touch()
    return {"real": real, "synthetic": synthetic}


def evict(tree: Path) -> None:
    """Drop a tree from the page cache without root."""
    for path in tree.rglob("*"):
        if path.is_file():
            fd = os.open(path, os.O_RDONLY)
            os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
            os.close(fd)


# ---- measuring

def run(cmd, env=None, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                          env={**os.environ, **(env or {})}, **kw)


def measure(cmd: list[str], env: dict | None = None, cwd: Path | None = None) -> dict:
    """Wall time and peak memory of one run; exit codes 0 and 1 (findings) are both fine."""
    full = {k: v for k, v in os.environ.items() if not k.startswith("OMP_")} | (env or {})
    with tempfile.TemporaryFile() as err:
        t0 = time.perf_counter()
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=err, env=full, cwd=cwd)
        _, status, usage = os.wait4(proc.pid, 0)
        wall = time.perf_counter() - t0
        proc.returncode = os.waitstatus_to_exitcode(status)
        err.seek(0)
        text = err.read().decode(errors="replace")
    if proc.returncode not in (0, 1):
        sys.exit(f"{cmd} failed ({proc.returncode}): {text[-500:]}")
    out = {"wall": wall, "rss_mb": usage.ru_maxrss / 1024}
    for key in ("discover", "scan", "max", "mean"):
        m = re.search(rf"{key}[:=]\s*([\d.]+)", text)
        if m:
            out[key] = float(m[1])
    return out


def summarize(samples: list[dict]) -> dict:
    out = {}
    for key in samples[0]:
        values = [s[key] for s in samples]
        q = statistics.quantiles(values, n=4)
        out[key] = {"median": statistics.median(values), "min": min(values), "max": max(values), "iqr": q[2] - q[0]}
    out["runs"] = len(samples)
    return out


def interleave(setups: dict[str, callable], rounds: int) -> dict:
    samples: dict[str, list] = {name: [] for name in setups}
    for i in range(rounds + 1):
        for name, fn in setups.items():
            sample = fn()
            if i:  # the first round warms caches
                samples[name].append(sample)
    return {name: summarize(s) for name, s in samples.items()}


def scan_cmd(tree: Path, threads: int | None, binary: Path = SENTINEL) -> list[str]:
    cmd = [str(binary), "scan", str(tree), "--format", "json", "--timing"]
    return cmd + (["-j", str(threads)] if threads else [])


def study(tree: Path, schedule: str, order: str, io: str, threads: int = 8) -> dict:
    res = run([str(STUDY), str(tree), order, io], env={"OMP_SCHEDULE": schedule, "OMP_NUM_THREADS": str(threads)},
              check=True)
    return json.loads(res.stdout)


# ---- experiments

def exp_threads(trees, rounds):
    out = {}
    for name, tree in trees.items():
        setups = {"serial": lambda t=tree: measure(scan_cmd(t, None, SERIAL))}
        for j in (1, 2, 4, 6, 8, 16):
            setups[str(j)] = lambda t=tree, j=j: measure(scan_cmd(t, j))
        out[name] = interleave(setups, rounds)
        hashes = {hashlib.sha256(run([str(b), "scan", str(tree), "--format", "json", *a]).stdout.encode()).hexdigest()
                  for b, a in [(SERIAL, [])] + [(SENTINEL, ["-j", str(j)]) for j in (1, 2, 4, 6, 8, 16)]}
        out[name]["identical_output"] = len(hashes) == 1
        out[name]["stats"] = json.loads(run([str(SENTINEL), "scan", str(tree), "--format", "json"]).stdout)["stats"]
    return out


def exp_cold(trees, rounds):
    tree = trees["real"]

    def cold(threads):
        evict(tree)
        return measure(scan_cmd(tree, threads))
    return interleave({str(j): lambda j=j: cold(j) for j in (1, 4, 8, 16)}, rounds)


def exp_schedule(trees, rounds):
    setups = {}
    for order in ("sorted", "unsorted"):
        for schedule in ("static", "static,1", "dynamic,1", "dynamic,16", "guided"):
            setups[f"{order} {schedule}"] = lambda s=schedule, o=order: study(trees["real"], s, o, "read")
    return interleave(setups, rounds)


def exp_io(trees, rounds):
    def one(io, cold):
        if cold:
            evict(trees["real"])
        return study(trees["real"], "dynamic,1", "sorted", io)
    return interleave({f"{io} {'cold' if cold else 'warm'}": lambda io=io, c=cold: one(io, c)
                       for cold in (False, True) for io in ("read", "mmap")}, rounds)


def exp_pinning(trees, rounds):
    setups = {}
    for threads in (4, 8):
        for label, env in {"none": {}, "close, cores": {"OMP_PROC_BIND": "close", "OMP_PLACES": "cores"},
                           "spread, cores": {"OMP_PROC_BIND": "spread", "OMP_PLACES": "cores"},
                           "close, threads": {"OMP_PROC_BIND": "close", "OMP_PLACES": "threads"}}.items():
            setups[f"{threads} threads: {label}"] = \
                lambda t=threads, e=env: measure(scan_cmd(trees["real"], t), env=e)
    return interleave(setups, rounds)


def exp_staged(trees, rounds):
    """Latency of a commit check in a repository of 2,500 files."""
    with tempfile.TemporaryDirectory(dir=CACHE) as tmp:
        repo = Path(tmp)
        run([sys.executable, str(ROOT / "scripts/generate_corpus.py"), "--out", tmp, "--seed", "3", "--files", "2500",
             "--lines", "100", "--secrets", "0"], check=True)
        git = ["git", "-C", tmp, "-c", "user.name=bench", "-c", "user.email=bench@example.invalid",
               "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"]
        for args in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "base"]):
            run([*git, *args], check=True)
        files = sorted(p for p in repo.rglob("*") if p.is_file() and ".git" not in p.parts and p.suffix != ".json")
        out = {}
        for count in (1, 10, 100):
            run([*git, "reset", "-q", "--hard"], check=True)
            for p in files[:count]:
                p.write_text(p.read_text() + "added line\n")
            run([*git, "add", "-A"], check=True)
            out[str(count)] = interleave({
                "sentinel": lambda: measure([str(SENTINEL), "scan", "--staged"], cwd=repo),
                "gitleaks": lambda: measure([gitleaks(), "git", "--pre-commit", "--staged", "--no-banner"], cwd=repo),
            }, max(rounds, 20))
        return out


def same_rules(tmp: Path) -> tuple[Path, Path, int]:
    """Config files that make both tools run the same provider rules and nothing else."""
    rules = tomllib.loads((ROOT / "rules/default.toml").read_text())["rules"]
    shared, dropped = [], []
    for r in rules:
        # Gitleaks uses RE2, which has no look-around.
        ok = "(?=" not in r["regex"] and "(?!" not in r["regex"] and "(?<" not in r["regex"] \
            and "(?|" not in r["regex"] and "\\1" not in r["regex"] and "generic" not in r.get("tags", [])
        (shared if ok else dropped).append(r)
    ours, theirs = tmp / "sentinel.toml", tmp / "gitleaks.toml"
    ours.write_text("[settings]\nentropy = false\ndisabled_rules = " + json.dumps([r["id"] for r in dropped]) + "\n")
    text = 'title = "same rules"\n'
    for r in shared:
        text += f"\n[[rules]]\nid = \"{r['id']}\"\nregex = '''{r['regex']}'''\nkeywords = {json.dumps(r['keywords'])}\n"
        if "secret_group" in r:
            text += f"secretGroup = {r['secret_group']}\n"
        if "entropy_min" in r:
            text += f"entropy = {r['entropy_min']}\n"
    theirs.write_text(text)
    return ours, theirs, len(shared)


def exp_gitleaks(trees, rounds):
    out = {}
    with tempfile.TemporaryDirectory() as tmp:
        ours, theirs, count = same_rules(Path(tmp))
        out["shared_rules"] = count
        for name, tree in trees.items():
            leaks = [gitleaks(), "dir", str(tree), "--no-banner", "--exit-code", "0", "-c", str(theirs),
                     "--max-decode-depth", "0"]
            setups = {}
            for j in (1, 8):
                setups[f"sentinel, {j}"] = lambda j=j: measure([*scan_cmd(tree, j), "--config", str(ours)])
                setups[f"gitleaks, {j}"] = lambda j=j: measure(leaks, env={"GOMAXPROCS": str(j)})
            result = interleave(setups, rounds)
            # The timing only means something if both tools found the same things.
            report = Path(tmp) / "g.json"
            run([*leaks, "-f", "json", "-r", str(report)], check=True)
            theirs_found = {(os.path.relpath(f["File"], tree), f["StartLine"], f["RuleID"])
                            for f in json.loads(report.read_text())}
            ours_found = {(f["file"], f["line"], f["rule_id"]) for f in
                          json.loads(run([*scan_cmd(tree, 8), "--config", str(ours)]).stdout)["findings"]}
            result["findings"] = {"both": len(ours_found & theirs_found), "sentinel_only": len(ours_found - theirs_found),
                                  "gitleaks_only": len(theirs_found - ours_found)}
            out[name] = result
    return out


def exp_startup(trees, rounds):
    """Time to scan one tiny file: the fixed cost inside every other measurement."""
    with tempfile.TemporaryDirectory() as tmp:
        ours, theirs, _ = same_rules(Path(tmp))
        tiny = Path(tmp) / "tiny"
        tiny.mkdir()
        (tiny / "a.txt").write_text("hello\n")
        leaks = [gitleaks(), "dir", str(tiny), "--no-banner", "--exit-code", "0"]
        return interleave({
            "sentinel, shared rules": lambda: measure([*scan_cmd(tiny, None), "--config", str(ours)]),
            "gitleaks, shared rules": lambda: measure([*leaks, "-c", str(theirs), "--max-decode-depth", "0"]),
            "sentinel, own rules": lambda: measure(scan_cmd(tiny, None)),
            "gitleaks, own rules": lambda: measure(leaks),
        }, rounds)


EXPERIMENTS = {"threads": exp_threads, "cold": exp_cold, "schedule": exp_schedule, "io": exp_io,
               "pinning": exp_pinning, "staged": exp_staged, "gitleaks": exp_gitleaks,
               "startup": exp_startup}


def machine() -> dict:
    info = Path("/proc/cpuinfo").read_text()
    cores = {(a, b) for a, b in re.findall(r"physical id\s*: (\d+).*?core id\s*: (\d+)", info, re.S)}
    governor = Path("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
    cache = (ROOT / "build/release/CMakeCache.txt").read_text()
    compiler = re.search(r"CMAKE_CXX_COMPILER:\w+=(.*)", cache)[1]
    return {
        "cpu": re.search(r"model name\s*: (.*)", info)[1], "cores": len(cores), "threads": os.cpu_count(),
        "governor": governor.read_text().strip() if governor.exists() else "unknown",
        "kernel": platform.release(), "compiler": run([compiler, "--version"]).stdout.splitlines()[0],
        "gitleaks": GITLEAKS_VERSION, "commit": run(["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"]).stdout.strip(),
        "load_before": round(os.getloadavg()[0], 2), "date": time.strftime("%Y-%m-%d"),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--only", help="comma-separated: " + ", ".join(EXPERIMENTS))
    ap.add_argument("--rounds", type=int, default=10)
    ap.add_argument("--report-only", action="store_true")
    args = ap.parse_args()

    data = json.loads(DATA.read_text()) if DATA.exists() else {}
    if not args.report_only:
        trees = prepare()
        for name in (args.only.split(",") if args.only else EXPERIMENTS):
            print("running", name, flush=True)
            env = machine()
            data[name] = {"machine": env, "results": EXPERIMENTS[name](trees, args.rounds)}
            DATA.parent.mkdir(parents=True, exist_ok=True)
            DATA.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n")
    import report_performance
    report_performance.write(data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
