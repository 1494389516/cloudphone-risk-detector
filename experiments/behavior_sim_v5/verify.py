"""Compute v5 synthetic session metrics; use --work to verify against local scores."""

import argparse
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


# Paired old/new false-positive counts in DELAYS order, then three-way outcomes
# on the base cohort. Each model seed uses the same 80 simulated human sessions.
COUNTS = {
    ("id", 101): (0,0, 0,0, 0,0, 0,0, 5,0, 5,0, 3,0, 54,0,26),
    ("id", 202): (0,0, 0,0, 0,0, 0,0, 4,0, 4,0, 3,0, 54,0,26),
    ("id", 303): (0,0, 0,0, 0,0, 0,0, 5,3, 6,1, 3,0, 54,0,26),
    ("id", 404): (0,1, 0,1, 0,0, 0,1, 4,1, 4,1, 2,0, 54,0,26),
    ("id", 505): (0,0, 0,0, 0,0, 0,0, 4,0, 5,0, 4,0, 54,0,26),
    ("ood", 101): (2,7, 3,7, 3,6, 5,6, 28,5, 23,5, 22,5, 22,3,55),
    ("ood", 202): (3,7, 3,7, 3,6, 5,6, 28,6, 21,6, 19,6, 22,3,55),
    ("ood", 303): (3,7, 3,7, 3,7, 5,7, 28,6, 21,7, 20,6, 22,2,56),
    ("ood", 404): (3,8, 3,8, 3,7, 5,7, 25,7, 23,6, 20,7, 22,4,54),
    ("ood", 505): (4,7, 3,7, 3,7, 5,6, 25,6, 21,6, 21,6, 22,3,55),
}


def read_counts():
    columns = [f"{kind}_{ms}" for ms in DELAYS for kind in ("old", "new")]
    columns.extend(OUTCOMES)
    counts = {}
    for key, row in COUNTS.items():
        if len(row) != len(columns) or any(not 0 <= n <= SESSIONS for n in row):
            raise ValueError(f"Invalid counts: {key}")
        values = dict(zip(columns, row))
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


def print_metrics(counts):
    def rate(split, *columns):
        total = sum(counts[split, seed][col] for seed in SEEDS for col in columns)
        return f"{total / (SESSIONS * len(SEEDS)):.2%}"

    for split in SPLITS:
        for delay in DELAYS:
            old = rate(split, f"old_{delay}")
            new = rate(split, f"new_{delay}")
            print(f"{split.upper()} {delay:3d} ms FPR: {old} -> {new}")
        print(f"{split.upper()} coverage: {rate(split, 'human', 'risk')}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, help="Original v5 prediction directory")
    args = parser.parse_args()
    counts = read_counts()
    if args.work:
        check_scores(args.work, counts)
    print_metrics(counts)
