"""Recompute the public v5 tables; optionally check counts against local scores."""

import argparse
import csv
import json
from pathlib import Path

try:
    import numpy as np
except ImportError:
    np = None


SPLITS = ("id", "ood")
SEEDS = (101, 202, 303, 404, 505)
DELAYS = (-10, 0, 12, 25, 40, 50, 60)
OUTCOMES = ("human", "risk", "unknown")
SESSIONS = 80


def read_counts(report):
    block = report.split("```csv\n", 1)[1].split("```", 1)[0]
    counts = {}
    for row in csv.DictReader(block.splitlines()):
        key = row.pop("split"), int(row.pop("seed"))
        values = {name: int(value) for name, value in row.items()}
        if key in counts or any(not 0 <= n <= SESSIONS for n in values.values()):
            raise ValueError(f"Duplicate or invalid counts: {key}")
        if sum(values[name] for name in OUTCOMES) != SESSIONS:
            raise ValueError(f"Incorrect three-way denominator: {key}")
        counts[key] = values
    if set(counts) != {(s, seed) for s in SPLITS for seed in SEEDS}:
        raise ValueError("Unexpected split or seed set")
    return counts


def check_scores(work, counts):
    if np is None:
        raise SystemExit("--work requires NumPy")
    rows = json.loads((work / "manifest.json").read_bytes())
    validation = [r["evidence"]["base"] for r in rows
                  if r["split"] == "val" and r["label"] and r["case"] != "replay"]
    if len(validation) != 200:
        raise ValueError("Incorrect validation cohort")
    threshold = np.quantile(validation, 0.95)
    for (split, seed), expected in counts.items():
        mask = np.array([r["split"] == split and not r["label"] for r in rows])
        if mask.sum() != SESSIONS:
            raise ValueError(f"Incorrect human cohort: {split}")
        evidence = np.array([r["evidence"]["base"] for r in rows], dtype=float)
        hit = evidence[mask] > threshold
        actual = {}
        for kind in ("old", "new"):
            with np.load(work / f"A-{kind}-{seed}.npz") as model:
                for delay in DELAYS:
                    flagged = model[f"delay_{delay}"][mask] >= model["t"]
                    actual[f"{kind}_{delay}"] = int(flagged.sum())
                if kind == "new":
                    wide = model["base"][mask] >= model["t"]
        with np.load(work / f"RF-T-{seed}.npz") as model:
            touch = model["base"][mask] > model["high"]
        # Only the wide-window branch can explicitly classify a session as human.
        human = hit & ~wide
        risk = np.where(hit, wide, touch)
        actual.update(human=int(human.sum()), risk=int(risk.sum()),
                      unknown=int((~human & ~risk).sum()))
        if actual != expected:
            raise ValueError(f"Prediction counts disagree for {split}, seed {seed}: {actual}")
    print("All per-seed counts match the original predictions.")


def verify_tables(report, counts):
    def rate(split, *columns):
        total = sum(counts[split, seed][col] for seed in SEEDS for col in columns)
        return f"{total / (SESSIONS * len(SEEDS)):.2%}"

    def check_row(label, cells):
        row = "| " + " | ".join([label, *cells]) + " |"
        if row not in report.splitlines():
            raise ValueError(f"Missing or inconsistent report row: {row}")
        print(row)

    for delay in DELAYS:
        check_row(str(delay), [rate(s, f"{k}_{delay}") for s in SPLITS for k in ("old", "new")])
    for split in SPLITS:
        rates = [rate(split, name) for name in OUTCOMES]
        check_row(split.upper(), rates + [rate(split, "human", "risk")])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, help="Original v5 prediction directory")
    args = parser.parse_args()
    report = Path(__file__).with_name("README.md").read_text(encoding="utf-8")
    counts = read_counts(report)
    if args.work:
        check_scores(args.work, counts)
    verify_tables(report, counts)
