"""Summarize paired CLI samples. See benchmarks/README.md for interpretation."""

import argparse
import csv
import math
import random
from statistics import median


def rates(rows, rounds):
    # A quick hit is dominated by startup and export. Give each *trial*
    # equal weight within a workload by dividing totals, not averaging rates.
    counts = [rows[i] for i in rounds]
    return sum(n for n, _ in counts) * 1e9 / sum(t for _, t in counts)


def compare(path, before, after):
    data = {}
    rounds = set()
    with open(path, newline="", encoding="utf-8") as file:
        for row in csv.DictReader(file):
            binary = row["binary"]
            if binary not in (before, after):
                continue
            key = int(row["workers"]), row["case"], int(row["reports"])
            values = data.setdefault(key, {before: {}, after: {}})[binary]
            i = int(row["round"])
            n, t = int(row["trials"]), int(row["wall_ns"])
            if i in values or n < 1 or t < 1:
                raise ValueError("Duplicate or invalid measurement")
            values[i] = n, t
            rounds.add(i)
    if before == after or not data or any(set(group) != rounds
                                          for cell in data.values() for group in cell.values()):
        raise ValueError("Expected complete paired rounds for two distinct binaries")
    indices = sorted(rounds)
    cells = []
    print(f"{len(indices)} rounds, {before} → {after}")
    for (workers, case, reports), cell in sorted(data.items()):
        a, b = cell[before], cell[after]
        if case == "easy":
            left, right = (median(t for _, t in row.values()) / 1e6 for row in (a, b))
            print(f"{workers}w easy median latency {left:.2f} → {right:.2f} ms "
                  f"({right / left - 1:+.1%})")
            continue
        cells.append((a, b))
        left, right = (rates(group, indices) for group in (a, b))
        mode = f"{reports} reports" if reports else "complete"
        print(f"{workers}w {case} ({mode}) {left:,.0f} → {right:,.0f} trials/s "
              f"({right / left - 1:+.1%})")

    def change(sample):
        ratios = (rates(b, sample) / rates(a, sample) for a, b in cells)
        return math.exp(sum(math.log(r) for r in ratios) / len(cells)) - 1

    if cells:
        print(f"Geometric mean of throughput ratios {change(indices):+.1%}")
        if len(indices) >= 5:
            # Resample whole rounds to keep the two processes and workloads paired.
            rng = random.Random(1)
            dist = sorted(change(rng.choices(indices, k=len(indices))) for _ in range(5000))
            print(f"Paired bootstrap 95% interval [{dist[125]:+.1%}, {dist[4874]:+.1%}]")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv")
    parser.add_argument("before")
    parser.add_argument("after")
    args = parser.parse_args()
    compare(args.csv, args.before, args.after)
