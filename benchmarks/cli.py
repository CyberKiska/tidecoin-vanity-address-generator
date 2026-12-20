"""Compare unmodified release binaries on real, disposable searches.

Examples (run from the project root, use a private local TMPDIR):
  python3 benchmarks/cli.py ./before ./after --rounds 12 > complete.csv
  python3 benchmarks/cli.py ./before ./after --workers 1 8 --reports 2 > sustained.csv

The only seeded randomness in this script controls execution order. Both
miners use the OS for every seed. No key, address or raw miner log is saved.
"""

import argparse
import csv
import itertools
import os
from pathlib import Path
import random
import re
import select
import subprocess
import sys
import tempfile
from time import perf_counter_ns


COMPLETE = {
    "prefix": ("TDe12", ""),
    "suffix": ("", "1234"),
    "mixed": ("TDe", "12"),
    "short-prefix": ("TDe1", ""),
    "short-suffix": ("", "123"),
    "short-mixed": ("TDe", "1"),
    "easy": ("T", ""),
}
SUSTAINED = {
    "prefix": ("TDe1234567", ""),
    "suffix": ("", "123456789"),
    "mixed": ("TDe12", "12345"),
}
REPORT = re.compile(rb"(\d+) (?:candidates previewed|candidate keys), ([0-9.]+) (?:keys|previews)/s")


def measure(binary, workers, case, reports):
    prefix, suffix = (SUSTAINED if reports else COMPLETE)[case]
    with tempfile.TemporaryDirectory(prefix="tdc-bench-") as tmp:
        out = Path(tmp) / "disposable.wif"
        args = [str(binary), f"--workers={workers}", f"--out={out}",
                f"--prefix={prefix}", f"--postfix={suffix}"]
        start = perf_counter_ns()
        if reports:
            # Read the same cumulative progress interval in each process.
            # Disable buffering so select() sees every report.
            with subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                  bufsize=0) as child:
                try:
                    for i in range(reports + 1):
                        if not select.select([child.stderr], [], [], 30)[0]:
                            raise RuntimeError("No progress within 30 seconds")
                        line = child.stderr.readline()
                        if i == 0 and b"Search workers:" not in line:
                            raise RuntimeError("Search failed to start")
                        if i and not REPORT.search(line):
                            raise RuntimeError("Missing progress report")
                    elapsed = perf_counter_ns() - start
                    if child.poll() is not None or out.exists() or b"on average" not in line:
                        raise RuntimeError("Unexpected winner in a sustained trial")
                finally:
                    if child.poll() is None:
                        child.kill()
                    child.wait()
        else:
            # Include startup, rejection, regeneration, verification, durable
            # publication and process exit. Keep validation outside the timer.
            run = subprocess.run(args, capture_output=True, timeout=180)
            elapsed = perf_counter_ns() - start
            address = run.stdout.strip()
            # 34 address bytes, a colon, 2,983 WIF characters and LF. Do
            # not read the spending key into the benchmark process.
            if (run.returncode or len(address) != 34 or not address.startswith(prefix.encode())
                    or not address.endswith(suffix.encode()) or out.stat().st_size != 3019):
                raise RuntimeError("No valid export")
            if os.name == "posix" and out.stat().st_mode & 0o077:
                raise RuntimeError("Insecure export permissions")
            with out.open("rb", buffering=0) as f:
                if f.read(35) != address + b":":
                    raise RuntimeError("File address differs from stdout")
            line = run.stderr.splitlines()[-1]
        match = REPORT.search(line)
        if not match or int(match[1]) == 0:
            raise RuntimeError("No trial count")
        return int(match[1]), elapsed, match[2].decode()


def positive(value):
    n = int(value)
    if n < 1:
        raise argparse.ArgumentTypeError("Expected a positive integer")
    return n


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", type=Path, nargs="+", help="Use distinct file names")
    parser.add_argument("--workers", nargs="+", type=positive, default=[8])
    parser.add_argument("--rounds", type=positive, default=6)
    parser.add_argument("--cases", nargs="+", choices=COMPLETE, default=["prefix", "suffix", "mixed"])
    parser.add_argument("--reports", type=positive, default=0,
                        help="Stop after this many five-second reports (POSIX only)")
    parser.add_argument("--seed", type=int, default=20261217, help="Benchmark order only")
    options = parser.parse_args()
    if options.reports and (os.name != "posix" or not set(options.cases) <= SUSTAINED.keys()):
        parser.error("Sustained mode requires POSIX and prefix, suffix or mixed")
    if len(set(options.cases)) != len(options.cases) or len(set(options.workers)) != len(options.workers):
        parser.error("Repeat with --rounds instead of duplicate cases or worker counts")
    binaries = [p.absolute() for p in options.binaries]
    if len({p.name for p in binaries}) != len(binaries):
        parser.error("Name the executables distinctly")
    rng = random.Random(options.seed)
    jobs = list(itertools.product(options.workers, options.cases))
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(["round", "binary", "workers", "case", "reports", "trials",
                     "wall_ns", "reported_per_s"])
    for i in range(1, options.rounds + 1):
        rng.shuffle(jobs)
        for workers, case in jobs:
            rng.shuffle(binaries)
            for binary in binaries:
                result = measure(binary, workers, case, options.reports)
                writer.writerow([i, binary.name, workers, case, options.reports, *result])
                sys.stdout.flush()


if __name__ == "__main__":
    main()
